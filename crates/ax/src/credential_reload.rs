//! Apply atomically replaced credential files through Aster's verified renewal API.
use aster_cli_kit::{Error, ErrorKind, Result};
use ax_runtime::sdk::Node as Enrollment;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

/// Poll the protected credential file and apply replacements.
///
/// One failed read or verification must not stop the host: the watcher logs
/// the failure and retries with exponential backoff ([`crate::backoff`]).
/// Retrying is strictly better than the previous fail-closed shutdown, and a
/// poisoned credential file degrades to a capped retry cadence, not a spin.
///
/// The file acts only when its content changes. Deployed runners keep the
/// deployment-time credential in the file while Aster renews the live one
/// through registration, so the file routinely differs from the node's
/// credential without being a replacement. Content that was applied or
/// refused is not submitted again until the file changes; only failures that
/// say nothing about the content (unsafe permissions, read errors, the
/// refresh deadline) are retried.
pub(crate) async fn watch(
    enrollment: Enrollment,
    path: &Path,
    root_owned: bool,
    applied: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut attempt: u32 = 0;
    let mut state = Reload::default();
    loop {
        if let Err(error) = watch_once(&enrollment, path, root_owned, &applied, &mut state).await {
            attempt += 1;
            let delay = crate::backoff::backoff_delay(attempt);
            tracing::error!(
                target: "aster::exec",
                kind = ?error.kind(),
                reason = %error,
                retry_delay_secs = delay.as_secs(),
                "credential refresh failed; retrying"
            );
            tokio::time::sleep(delay).await;
        } else {
            attempt = 0;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

/// What the watcher remembers between passes.
#[derive(Default)]
struct Reload {
    /// Digest of the file content that was applied or refused.
    settled: Option<[u8; 32]>,
    /// The live credential is the file's, but the `applied` callback has not
    /// yet succeeded. It is retried on later passes without refreshing again.
    unpublished: bool,
}

impl Reload {
    fn publish(&mut self, applied: &impl Fn() -> Result<()>) -> Result<()> {
        self.unpublished = true;
        applied()?;
        self.unpublished = false;
        Ok(())
    }
}

/// The node operations the watcher needs.
trait Renewal {
    /// The chain the node currently presents, if any.
    fn current_chain(&self) -> Option<String>;
    /// Verify and install `chain`; the count of peers not yet reached.
    fn replace(
        &self,
        chain: &str,
    ) -> impl std::future::Future<Output = std::result::Result<usize, String>> + Send;
}

impl Renewal for Enrollment {
    fn current_chain(&self) -> Option<String> {
        self.credential()
            .ok()
            .flatten()
            .map(|credential| credential.chain().to_owned())
    }

    fn replace(
        &self,
        chain: &str,
    ) -> impl std::future::Future<Output = std::result::Result<usize, String>> + Send {
        let node = self.clone();
        let chain = chain.to_owned();
        async move {
            node.replace_credential(&chain)
                .await
                .map(|replacement| replacement.unreached.len())
                .map_err(|error| error.to_string())
        }
    }
}

async fn watch_once(
    enrollment: &impl Renewal,
    path: &Path,
    root_owned: bool,
    applied: &impl Fn() -> Result<()>,
    state: &mut Reload,
) -> Result<()> {
    if state.unpublished {
        state.publish(applied)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let owner = if root_owned {
        0
    } else {
        crate::platform::euid()
    };
    let forbidden = if root_owned { 0o027 } else { 0o077 };
    if !meta.is_file() || meta.uid() != owner || meta.mode() & forbidden != 0 || meta.len() > 65536
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "credential file has unsafe ownership, permissions or size",
        ));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(65537).read_to_end(&mut bytes)?;
    let digest: [u8; 32] = Sha256::digest(&*bytes).into();
    if state.settled == Some(digest) {
        return Ok(());
    }
    if bytes.len() > 65536 {
        state.settled = Some(digest);
        return Err(Error::usage("credential file too large"));
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        state.settled = Some(digest);
        return Err(Error::usage("credential file must be text"));
    };
    let text = text.trim();
    if current_credential_is(enrollment, text) {
        state.settled = Some(digest);
        return Ok(());
    }
    let replacement = tokio::time::timeout(Duration::from_secs(30), enrollment.replace(text));
    tokio::pin!(replacement);
    let mut notified = false;
    loop {
        tokio::select! {
            result=&mut replacement=>{
                match result {
                    Ok(Ok(unreached))=>{
                        state.settled = Some(digest);
                        tracing::info!(target:"aster::exec",unreached_peers=unreached,"credential refreshed from its protected file");
                    }
                    Ok(Err(error))=>{
                        state.settled = Some(digest);
                        return Err(Error::new(ErrorKind::Denied,format!("replacement credential was refused; waiting for the file to change: {error}")));
                    }
                    Err(_) if current_credential_is(enrollment, text)=>{
                        state.settled = Some(digest);
                        tracing::warn!(target:"aster::exec","credential applied; peer re-presentation deadline exceeded");
                    }
                    Err(_)=>return Err(Error::new(ErrorKind::Unavailable,"credential refresh deadline exceeded")),
                }
                if !notified {state.publish(applied)?;}
                break;
            }
            _=tokio::time::sleep(Duration::from_millis(10)),if !notified=>{
                // Aster verifies and installs the own credential before
                // contacting existing peers. Readiness need not wait on
                // an offline peer, and no API restart is necessary.
                if current_credential_is(enrollment, text) {state.publish(applied)?;notified=true;}
            }
        }
    }
    Ok(())
}

fn current_credential_is(node: &impl Renewal, expected: &str) -> bool {
    node.current_chain().is_some_and(|chain| chain == expected)
}
