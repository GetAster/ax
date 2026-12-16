//! Shared private-file and signed-authority checks for Unix provisioning.
use super::*;
use std::process::Stdio;
use std::{
    fs,
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};
use tokio::process::Command;

pub(super) fn key(value: &str) -> Result<[u8; 32]> {
    aster_exec::policy::parse_node_id(value)
        .ok_or_else(|| Error::usage("expected a canonical public identity"))
}

pub(super) async fn command(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    let output = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Error::usage("account/service command timed out"))??;
    if !output.status.success() {
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "{program} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    if output.stdout.len() > 65536 {
        return Err(Error::usage("account/service response too large"));
    }
    Ok(output.stdout)
}

pub(super) fn protected(path: &Path, uid: u32, private: bool) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & if private { 0o077 } else { 0o027 } != 0
        || meta.len() > 65536
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "provision file has unsafe ownership, permissions or size",
        ));
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(Error::usage("provision file too large"));
    }
    Ok(bytes)
}

pub(super) fn write(path: &Path, bytes: &[u8], uid: u32, gid: u32, mode: u32) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        if mode == 0o644 {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "unsafe public discovery record",
                ));
            }
        } else {
            let _ = protected(path, uid, mode == 0o600)?;
        }
    }
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        // SAFETY: fchown acts on the live owned file's fd and takes the
        // numeric uid/gid by value; it cannot fail memory-safely, and the
        // error path reports the OS error.
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        fs::rename(&temp, path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub(super) fn read_request() -> Result<Configure> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(Error::usage("bootstrap request too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::usage("invalid bootstrap configuration"))
}

pub(super) fn validate_request(
    prepared: &Prepared,
    request: &Configure,
    node_key: &Path,
    node_owner: u32,
) -> Result<()> {
    let root = key(&request.root)?;
    crate::messaging::provisioning::validate(
        &request.registration_grant,
        root,
        key(&prepared.node_id)?,
        None,
    )?;
    key(&request.namespace)?;
    key(&request.owner)?;
    let secret = String::from_utf8(protected(node_key, node_owner, true)?)?;
    let secret = aster_keystore::RootSecret::from_bytes(key(secret.trim())?);
    if secret.public_key_hex() != prepared.node_id {
        return Err(Error::new(
            ErrorKind::Denied,
            "runner key differs from prepared identity",
        ));
    }
    crate::enrollment_host::validate_delegation(
        secret.as_bytes(),
        root,
        &request.audience,
        &request.delegation,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )
    .map_err(|_| {
        Error::new(
            ErrorKind::Denied,
            "issuer delegation does not match runner trust or persistent invite permissions",
        )
    })?;
    crate::deploy::bootstrap::verify_credential(
        &hex::encode(root),
        &request.audience,
        request.credential.trim(),
        &prepared.node_id,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )
    .map_err(|_| {
        Error::new(
            ErrorKind::Denied,
            "host credential does not match runner trust, identity or validity",
        )
    })?;
    Ok(())
}

/// Validate retained authority before any configuration or credential replacement.
pub(super) fn write_messaging(
    config: &Value,
    prepared: &Prepared,
    request: &Configure,
    uid: u32,
    gid: u32,
    private: bool,
) -> Result<()> {
    let messaging: crate::messaging::provisioning::MessagingConfig =
        serde_json::from_value(config["messaging"].clone())?;
    let previous = if std::fs::symlink_metadata(&messaging.grant_file).is_ok() {
        Some(serde_json::from_slice(&protected(
            &messaging.grant_file,
            uid,
            private,
        )?)?)
    } else {
        None
    };
    // A configuration already recording authority must not silently recreate a lost grant.
    let server_path = messaging.grant_file.parent().unwrap().join("server.json");
    if previous.is_none() && server_path.exists() {
        let old: Value = serde_json::from_slice(&protected(&server_path, uid, private)?)?;
        if old.get("messaging").is_some() {
            return Err(Error::new(
                ErrorKind::Denied,
                "recorded registration authority is missing",
            ));
        }
    }
    crate::messaging::provisioning::validate(
        &request.registration_grant,
        key(&request.root)?,
        key(&prepared.node_id)?,
        previous.as_ref(),
    )?;
    let discovery = crate::messaging::provisioning::Discovery {
        version: crate::messaging::provisioning::DISCOVERY_VERSION,
        root: crate::messaging::keys::PublicKey(key(&request.root)?),
        node: crate::messaging::keys::PublicKey(key(&prepared.node_id)?),
        registration_socket: messaging.registration_socket,
        registration_principal: messaging.registration_principal,
        // Unix authenticates its socket by file ownership, so the Windows
        // pipe secret is neither generated nor written into this record.
        pipe_secret: String::new(),
    };
    write(
        &messaging.grant_file,
        &serde_json::to_vec(&request.registration_grant)?,
        uid,
        gid,
        if private { 0o600 } else { 0o640 },
    )?;
    write(
        &messaging.discovery_file,
        &serde_json::to_vec(&discovery)?,
        uid,
        gid,
        if private { 0o600 } else { 0o644 },
    )?;
    Ok(())
}
