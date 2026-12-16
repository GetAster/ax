//! The workspace-transfer portal: the in-process components that own portal
//! state on an existing enrolled node, plus the client-side transfer
//! protocol types the `ax workspace` CLI drives. No transport or root
//! identity is created here, and it is not a process role: the owner-side
//! broker and the deployed host service each host a portal and the pull and
//! transfer services in their own process. "Host" names the portal side of
//! a workspace transfer, not a host machine.
use anyhow::{Result, ensure};
#[cfg(unix)]
pub(crate) use aster_exec::unix_millis as now_ms;
use ax_runtime::sdk;
#[cfg(unix)]
use ax_runtime::transfer;
#[cfg(unix)]
use ax_workspace::ExecutionJournal;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{sync::Arc, time::Duration};
#[cfg(unix)]
use tokio::sync::Mutex;

#[cfg(unix)]
pub(crate) const SERVICE: &str = "ax.workspace";
pub(crate) const CONTROL_LIMIT: usize = 8 * 1024 * 1024;

/// Debug-only phase evidence; never records credentials, paths or request bodies.
#[cfg(unix)]
pub(crate) struct WorkspacePhase {
    phase: &'static str,
    started: std::time::Instant,
    completed: bool,
}
#[cfg(unix)]
impl WorkspacePhase {
    pub(crate) fn new(phase: &'static str) -> Self {
        Self {
            phase,
            started: std::time::Instant::now(),
            completed: false,
        }
    }
    pub(crate) fn finish(mut self) {
        self.completed = true;
    }
}
#[cfg(unix)]
impl Drop for WorkspacePhase {
    fn drop(&mut self) {
        tracing::debug!(target: "ax::workspace_profile", phase = self.phase,
            elapsed_us = self.started.elapsed().as_micros() as u64,
            completed = self.completed, "workspace phase");
    }
}

mod access;
pub(crate) use access::{ACCESS_VERSION, Configuration, Role};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub node_id: String,
    pub relay_url: Option<String>,
    pub direct_addresses: Vec<String>,
}
impl From<sdk::NodeAddr> for Route {
    fn from(addr: sdk::NodeAddr) -> Self {
        Self {
            node_id: addr.node_id.into_string(),
            relay_url: addr.relay_url,
            direct_addresses: addr.direct_addresses,
        }
    }
}
impl Route {
    pub(crate) fn address(&self) -> Result<sdk::NodeAddr> {
        ax_workspace::live::node_bytes(&self.node_id)?;
        Ok(sdk::NodeAddr {
            node_id: sdk::NodeId::from_hex(self.node_id.clone()),
            relay_url: self.relay_url.clone(),
            direct_addresses: self.direct_addresses.clone(),
        })
    }
}

#[derive(Clone, Copy)]
#[cfg(unix)]
enum ConfigureMode {
    OwnerRunner,
    OwnerClient,
    RestoreRunner,
    RestoreClient,
}

/// The started server's node and enrollment a portal acts through.
#[cfg(unix)]
struct Attached {
    node: sdk::Node,
    enrollment: sdk::enrollment::Enrollment,
}

#[cfg(unix)]
pub(crate) struct PortalHost {
    /// Set once by [`PortalHost::attach`], after the server has started: the
    /// catalog must be registered on its builder before that.
    attached: std::sync::OnceLock<Attached>,
    pub node_id: String,
    pub context: transfer::Context,
    pub root: [u8; 32],
    pub state: PathBuf,
    current: Mutex<std::collections::BTreeMap<String, Configuration>>,
    legacy_workspace: Mutex<Option<String>>,
    transfers: Arc<access::Transfers>,
    pub publication: Arc<Mutex<()>>,
    pub sources: Mutex<std::collections::BTreeMap<String, transfer::Source>>,
    pub live_publications: Mutex<
        std::collections::BTreeMap<
            String,
            (
                PublishRequest,
                ax_workspace::live::LiveReference,
                transfer::Publication,
                bool,
            ),
        >,
    >,
    // Retains native catalog ownership even when Windows tests do not register it.
    #[cfg_attr(windows, allow(dead_code))]
    pub catalog: transfer::Catalog,
}
#[cfg(unix)]
impl PortalHost {
    /// A portal for the node `node_id` on `runtime`. Its catalog goes on the
    /// server's builder ([`crate::service_startup::RpcStartup`]) and the
    /// started server is attached with [`attach`](Self::attach).
    pub(crate) async fn new(
        runtime: sdk::composition::SharedRuntime,
        node_id: String,
        root: [u8; 32],
        state: PathBuf,
    ) -> Result<Self> {
        ax_workspace::live::node_bytes(&node_id)?;
        let context = transfer::Context::new(&runtime)?;
        let catalog = ax_workspace::wait(context.catalog()?).await?;
        Ok(Self {
            attached: std::sync::OnceLock::new(),
            node_id,
            context,
            root,
            state,
            current: Mutex::new(Default::default()),
            legacy_workspace: Mutex::new(None),
            transfers: Arc::default(),
            catalog,
            publication: Arc::new(Mutex::new(())),
            sources: Mutex::new(Default::default()),
            live_publications: Mutex::new(Default::default()),
        })
    }
    /// Act through `server`'s node and enrollment. The server must be the
    /// one started with this portal's catalog and node identity.
    pub(crate) fn attach(&self, server: &sdk::AsterServer) -> Result<()> {
        let node = server.node().clone();
        ensure!(
            node.id().as_str() == self.node_id,
            "workspace portal belongs to another node"
        );
        let enrollment = server
            .enrollment()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("workspace transfer requires an enrolled server"))?;
        self.attached
            .set(Attached { node, enrollment })
            .map_err(|_| anyhow::anyhow!("workspace portal is already attached"))
    }
    fn attached(&self) -> Result<&Attached> {
        self.attached
            .get()
            .ok_or_else(|| anyhow::anyhow!("workspace portal has no started server"))
    }
    pub(crate) fn node(&self) -> Result<&sdk::Node> {
        Ok(&self.attached()?.node)
    }
    /// Live admission of `peer` (hexadecimal node id) by this node's enrollment.
    pub(crate) async fn check_peer(&self, peer: &str) -> Result<()> {
        let key = ax_workspace::live::node_bytes(peer)?;
        self.attached()?
            .enrollment
            .check_peer(&key)
            .await
            .map(|_| ())
            .map_err(|error| anyhow::anyhow!("workspace peer not admitted: {error}"))
    }
    pub(crate) async fn configure(&self, config: &Configuration) -> Result<()> {
        self.configure_at(
            config,
            self.state.join("access.json"),
            ConfigureMode::OwnerRunner,
        )
        .await
    }
    /// The owner daemon serves several runners; each has its own access revision.
    pub(crate) async fn configure_client(&self, config: &Configuration) -> Result<()> {
        config.validate(&self.root, None)?;
        let _publication = self.publication.lock().await;
        let legacy = self.state.join("access.json");
        // Existing client installations keep their first runner in access.json.
        // Keep updating that same record, so restore cannot replay a stale copy.
        let per_workspace = self
            .state
            .join("client-access")
            .join(format!("{}.json", config.tree));
        let saved = if per_workspace.try_exists()? {
            per_workspace
        } else if legacy.try_exists()?
            && read_json::<Configuration>(&legacy)
                .map(|old| old.tree == config.tree)
                .unwrap_or(false)
        {
            legacy
        } else {
            per_workspace
        };
        self.configure_locked(config, saved, ConfigureMode::OwnerClient)
            .await
    }
    async fn configure_at(
        &self,
        config: &Configuration,
        saved: PathBuf,
        mode: ConfigureMode,
    ) -> Result<()> {
        let _publication = self.publication.lock().await;
        self.configure_locked(config, saved, mode).await
    }
    /// The publication lock owns both the durable read/update and in-memory grant.
    async fn configure_locked(
        &self,
        config: &Configuration,
        saved: PathBuf,
        mode: ConfigureMode,
    ) -> Result<()> {
        let restoring = matches!(
            mode,
            ConfigureMode::RestoreRunner | ConfigureMode::RestoreClient
        );
        let mut current = self.current.lock().await;
        let validation = (|| -> Result<bool> {
            config.validate(&self.root, None)?;
            let disk = if saved.try_exists()? {
                Some(read_json::<Configuration>(&saved))
            } else {
                None
            };
            let disk = match disk {
                Some(Err(error)) if restoring || temporary_access_io(&error) => return Err(error),
                other => other,
            };
            let valid_disk = disk
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .filter(|old| old.version == ACCESS_VERSION);
            let memory = if matches!(
                mode,
                ConfigureMode::OwnerRunner | ConfigureMode::RestoreRunner
            ) {
                current.values().next()
            } else {
                current.get(&config.tree)
            };
            config.validate(&self.root, memory.or(valid_disk))?;
            if restoring {
                ensure!(
                    valid_disk == Some(config),
                    "saved workspace access is unavailable, invalid or changed during restore"
                );
            }
            Ok(disk.is_some() && valid_disk.is_none())
        })();
        let archive = match validation {
            Ok(archive) => archive,
            Err(error) => {
                drop(current);
                if matches!(mode, ConfigureMode::RestoreClient) && !temporary_access_io(&error) {
                    self.invalidate_client_workspace_locked(&config.tree).await;
                }
                return Err(error);
            }
        };
        if restoring && current.get(&config.tree) == Some(config) {
            // add_address registers local hints without dialing. Its native
            // errors require corrected input or recreated runtime/node handles;
            // there is no transient network side effect to retry here.
            return Ok(());
        }
        if !restoring {
            for peer in &config.peers {
                self.node()?.add_node_addr(peer.address()?)?;
            }
            if archive {
                // Only explicit owner configure recovers unreadable state. Keep
                // rejected bytes, and never lower a valid in-memory revision.
                std::fs::rename(
                    &saved,
                    saved.with_extension(format!("rejected-{}.json", uuid::Uuid::new_v4())),
                )?;
            }
            save_json(&saved, config)?;
        }
        current.insert(config.tree.clone(), config.clone());
        drop(current);
        if saved == self.state.join("access.json") {
            *self.legacy_workspace.lock().await = Some(config.tree.clone());
        }
        self.transfers.cancel(&self.node_id, Some(config), None);
        self.close_publications(Some(config), None).await?;
        if restoring {
            // Durable authority takes effect before fallible route preparation:
            // a routing error must not leave older permissions installed.
            for peer in &config.peers {
                self.node()?.add_node_addr(peer.address()?)?;
            }
        }
        Ok(())
    }
    #[cfg(unix)]
    pub(crate) async fn connection(&self, peer: &str) -> Result<sdk::rpc::RpcConnection> {
        ax_workspace::live::node_bytes(peer)?;
        // The daemon opens its existing remote before dispatching a local pull,
        // so the node already holds that peer's route and admission.
        Ok(self
            .node()?
            .rpc_connect(&sdk::NodeId::from_hex(peer.to_owned()))
            .await?)
    }
    pub(crate) async fn restore(&self) -> Result<()> {
        let _publication = self.publication.lock().await;
        let path = self.state.join("access.json");
        if path.try_exists()? {
            self.configure_locked(&read_json(&path)?, path, ConfigureMode::RestoreRunner)
                .await?;
        }
        Ok(())
    }
    /// Startup warmup: reject each bad record without hiding healthy runners.
    pub(crate) async fn restore_client(&self) -> Result<()> {
        let mut paths = vec![self.state.join("access.json")];
        let clients = self.state.join("client-access");
        if clients.try_exists()? {
            for entry in std::fs::read_dir(clients)? {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "json")
                    && path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .is_some_and(|stem| ax_workspace::live::node_bytes(stem).is_ok())
                {
                    paths.push(path);
                }
            }
        }
        for path in paths {
            let _publication = self.publication.lock().await;
            let loaded: Result<Option<Configuration>> = async {
                if !path.try_exists()? {
                    return Ok(None);
                }
                let config: Configuration = read_json(&path)?;
                config.validate(&self.root, None)?;
                if path == self.state.join("access.json") {
                    let preferred = self
                        .state
                        .join("client-access")
                        .join(format!("{}.json", config.tree));
                    if preferred.try_exists()? {
                        return Ok(None);
                    }
                } else {
                    ensure!(
                        path.file_stem().and_then(|stem| stem.to_str())
                            == Some(config.tree.as_str()),
                        "saved workspace identity differs"
                    );
                }
                Ok(Some(config))
            }
            .await;
            let result = match loaded {
                Ok(Some(config)) => {
                    self.configure_locked(&config, path.clone(), ConfigureMode::RestoreClient)
                        .await
                }
                Ok(None) => Ok(()),
                Err(error) => {
                    let tree = if path == self.state.join("access.json") {
                        let known = self.legacy_workspace.lock().await.clone();
                        known.filter(|tree| {
                            !self
                                .state
                                .join("client-access")
                                .join(format!("{tree}.json"))
                                .try_exists()
                                .unwrap_or(false)
                        })
                    } else {
                        path.file_stem()
                            .and_then(|stem| stem.to_str())
                            .map(str::to_owned)
                    };
                    if let Some(tree) = tree
                        && !temporary_access_io(&error)
                    {
                        self.invalidate_client_workspace_locked(&tree).await;
                    }
                    Err(error)
                }
            };
            if let Err(error) = result {
                tracing::warn!(path = %path.display(), %error, "workspace access record rejected");
            }
        }
        Ok(())
    }
    /// The requested workspace alone determines transfer admission. An unrelated
    /// runner's damaged record must not prevent this runner's publication.
    pub(crate) async fn restore_client_workspace(&self, tree: &str) -> Result<()> {
        ensure!(
            hex::encode(ax_workspace::live::node_bytes(tree)?) == tree,
            "workspace identity must be canonical hexadecimal"
        );
        let _publication = self.publication.lock().await;
        let loaded: Result<(Configuration, PathBuf)> = async {
            let per_workspace = self
                .state
                .join("client-access")
                .join(format!("{tree}.json"));
            let path = if per_workspace.try_exists()? {
                per_workspace
            } else {
                self.state.join("access.json")
            };
            let config: Configuration = read_json(&path)?;
            ensure!(config.tree == tree, "saved workspace identity differs");
            Ok((config, path))
        }
        .await;
        match loaded {
            Ok((config, path)) => {
                self.configure_locked(&config, path, ConfigureMode::RestoreClient)
                    .await
            }
            Err(error) => {
                if !temporary_access_io(&error) {
                    self.invalidate_client_workspace_locked(tree).await;
                }
                Err(error)
            }
        }
    }
    async fn invalidate_client_workspace_locked(&self, tree: &str) {
        let previous = self.current.lock().await.remove(tree);
        if let Some(mut withdrawn) = previous {
            withdrawn.active = false;
            self.transfers.cancel(&self.node_id, Some(&withdrawn), None);
            if let Err(error) = self.close_publications(Some(&withdrawn), None).await {
                tracing::warn!(%error, "rejected workspace publication cleanup failed");
            }
        }
    }
    pub(crate) async fn writer(&self, tree: &str, caller: &str) -> Result<()> {
        self.grants(tree, [(caller, true), (&self.node_id, false)])
            .await
    }
    pub(crate) async fn reader(&self, tree: &str, peer: &str) -> Result<()> {
        self.grants(tree, [(&self.node_id, false), (peer, false)])
            .await
    }
    async fn grants(&self, tree: &str, peers: [(&str, bool); 2]) -> Result<()> {
        let current = self.current.lock().await;
        let config = current
            .get(tree)
            .ok_or_else(|| anyhow::anyhow!("workspace access unavailable"))?;
        for (peer, write) in peers {
            config.permits(tree, &self.node_id, peer, write)?;
        }
        drop(current);
        for (peer, _) in peers {
            if peer != self.node_id {
                self.check_peer(peer).await?;
            }
        }
        Ok(())
    }
    /// Close every source engine that no live publication uses. An engine
    /// holds its scope's operation store and owner lock open, and live
    /// publication reuses nothing an engine caches between publications, so
    /// keeping one per scope ever published exhausts the daemon's descriptors.
    /// A publication owner kept after its record is removed still holds the
    /// engine's native state, and its scope cannot reopen until it drops.
    /// The caller holds `self.publication`, which orders this after any
    /// publish that opened an engine and has not yet recorded its publication.
    pub(crate) async fn release_unused_sources(&self) {
        let used: std::collections::BTreeSet<String> = self
            .live_publications
            .lock()
            .await
            .values()
            .map(|(request, reference, _, _)| source_scope(request, reference.receiver))
            .collect();
        self.sources
            .lock()
            .await
            .retain(|scope, _| used.contains(scope));
    }
    pub(crate) async fn shutdown(&self) {
        self.transfers.cancel(&self.node_id, None, None);
        let publications = std::mem::take(&mut *self.live_publications.lock().await);
        for (_, (_, _, publication, _)) in publications {
            if let Ok(close) = publication.close() {
                let _ = ax_workspace::wait(close).await;
            }
        }
        self.sources.lock().await.clear();
        self.current.lock().await.clear();
        let context = self.context.clone();
        let _ = tokio::task::spawn_blocking(move || context.shutdown()).await;
    }
}
/// The source engine scope of a live publication. The receiver is hashed in
/// its lowercase hexadecimal spelling, so a publication's recorded receiver
/// names the same scope as the request that opened its engine.
#[cfg(unix)]
pub(crate) fn source_scope(request: &PublishRequest, receiver: [u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(request.source.as_os_str().as_encoded_bytes());
    digest.update([0]);
    digest.update(hex::encode(receiver).as_bytes());
    hex::encode(digest.finalize())
}
/// A failed request never admits new work from cache. Temporary resource/I/O
/// failures alone do not revoke the owner's already validated in-memory grant;
/// owner changes are committed under publication ownership and cancel directly.
#[cfg(unix)]
fn temporary_access_io(error: &anyhow::Error) -> bool {
    let Some(source) = error.downcast_ref::<std::io::Error>() else {
        return false;
    };
    let temporary = matches!(
        source.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::OutOfMemory
    );
    #[cfg(unix)]
    let temporary = temporary
        || matches!(
            source.raw_os_error(),
            Some(libc::EMFILE) | Some(libc::ENFILE)
        );
    temporary
}
pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(
        &crate::files::read_bounded(path, CONTROL_LIMIT, true).map_err(|error| {
            if error.kind() == ax_platform::ErrorKind::Failure
                && let Some(source) = error.io_source()
            {
                let source = anyhow::Error::new(match source.raw_os_error() {
                    Some(code) => std::io::Error::from_raw_os_error(code),
                    None => std::io::Error::new(source.kind(), source.to_string()),
                });
                let message = error.to_string();
                return if message == source.to_string() {
                    source
                } else {
                    source.context(message)
                };
            }
            anyhow::anyhow!(error.to_string())
        })?,
    )?)
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn execution_journal(
    context: &transfer::Context,
    state: &Path,
) -> Result<ExecutionJournal> {
    private_directory(state)?;
    ExecutionJournal::open(context, &state.join("ownership")).map_err(Into::into)
}

fn private_directory(directory: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(directory)?;
        ensure!(
            m.is_dir() && m.uid() == crate::platform::euid() && m.mode() & 0o077 == 0,
            "workspace state directory must be private"
        );
    }
    Ok(())
}

// Flush control-record bytes before replacement. Unix also flushes the parent
// directory; Windows replaces the file in the same directory.
pub(crate) fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    use std::io::Write;
    let directory = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("state path has no parent"))?;
    private_directory(directory)?;
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= CONTROL_LIMIT,
        "workspace control record exceeds 8 MiB"
    );
    let temporary = directory.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(not(windows))]
    std::fs::rename(&temporary, path)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };

        let wide = |path: &Path| -> Result<Vec<u16>> {
            let mut value: Vec<u16> = path.as_os_str().encode_wide().collect();
            ensure!(!value.contains(&0), "state path contains a NUL");
            value.push(0);
            Ok(value)
        };
        // Canonicalizing only the existing parent supplies Windows verbatim
        // paths without following an existing destination link before replacement.
        let parent = std::fs::canonicalize(if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        })?;
        let source_name = temporary
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("temporary state path has no file name"))?;
        let destination_name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("state path has no file name"))?;
        let source = wide(&parent.join(source_name))?;
        let destination = wide(&parent.join(destination_name))?;
        // SAFETY: both paths are NUL-terminated UTF-16 buffers without interior
        // NULs and remain alive for the synchronous call.
        let moved = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(unix)]
    std::fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TransferDurability {
    #[default]
    Reconstructible,
    Durable,
}
impl TransferDurability {
    /// The direct transfer API this bridges to is composed only by the
    /// linux/macOS transfer services; no Windows path names the type.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn sdk(self) -> ax_workspace::direct::ReceiveDurability {
        match self {
            Self::Reconstructible => ax_workspace::direct::ReceiveDurability::Reconstructible,
            Self::Durable => ax_workspace::direct::ReceiveDurability::Durable,
        }
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishRequest {
    pub id: String,
    pub tree: String,
    pub source: PathBuf,
    pub destination: String,
    pub destination_root: Option<(u64, u64)>,
    pub durability: crate::workspace_host::TransferDurability,
    pub execute: Option<aster_exec::contract::ExecRequestV1>,
    pub git: bool,
    /// The CLI resolved Git selection before publishing a push; the runner
    /// re-detects for a pull where the source is remote.
    #[serde(default)]
    pub directory: bool,
    pub excludes: Vec<String>,
    pub includes: BTreeSet<String>,
    pub sensitive_overrides: BTreeSet<String>,
    pub delete: bool,
    pub delete_paths: BTreeSet<String>,
}
impl PublishRequest {
    #[cfg(unix)]
    pub(crate) fn selection(&self) -> serde_json::Value {
        serde_json::json!({"mode":if self.git { "git" } else { "directory" }, "includes":self.includes,"excludes":self.excludes,"sensitive_overrides":self.sensitive_overrides,"delete_missing_tracked":self.delete,"deletions":self.delete_paths})
    }
}
/// A pull's client-side request: the runner serves the source and the client
/// daemon receives into the local destination and records the outcome.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullRequest {
    #[serde(default)]
    pub durability: crate::workspace_host::TransferDurability,
    pub id: String,
    pub tree: String,
    /// Runner node serving the published source.
    pub source_node: String,
    pub destination: String,
    #[serde(default)]
    pub manifest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<ax_workspace::live::LiveReference>,
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn inventory_path(state: &Path, root: &Path, side: &str) -> Result<PathBuf> {
    use sha2::{Digest, Sha256};
    let parent = state.join("inventory");
    private_directory(&parent)?;
    Ok(parent.join(format!(
        "{side}-{}.json",
        hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()))
    )))
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransferRequest {
    #[serde(default)]
    pub durability: TransferDurability,
    pub id: String,
    pub tree: String,
    pub destination: String,
    #[serde(default)]
    pub manifest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<ax_workspace::live::LiveReference>,
    pub execute: Option<aster_exec::contract::ExecRequestV1>,
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
impl TransferRequest {
    fn validate_execution_id(&self) -> Result<()> {
        if let Some(command) = &self.execute {
            ensure!(
                uuid::Uuid::parse_str(&command.request_id)? == uuid::Uuid::parse_str(&self.id)?,
                "execution request ID differs from transfer ID"
            );
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn destination_overlap(destination: &Path, state: &Path) -> Option<&'static str> {
    if destination == state {
        Some("is")
    } else if destination.starts_with(state) {
        Some("is inside")
    } else if state.starts_with(destination) {
        Some("contains")
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_destination_overlap(destination: &Path, state: &Path) -> Result<()> {
    let Some(relation) = destination_overlap(destination, state) else {
        return Ok(());
    };
    anyhow::bail!(
        "remote workspace destination {destination:?} {relation} runner private state {state:?}; use a separate remote project directory"
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod completion;
/// Live source publication, shared by the client daemon (push) and the
/// runner's TransferService (pull).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod live;
/// Client-side reception for pulls; the runner publishes and this host
/// receives and records.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pull;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod receivers;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use pull::PullService;
/// Age-based pruning of retired transfer captures and records.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod retention;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use service::TransferService;

pub(crate) fn transfer_error(error: anyhow::Error) -> aster_cli_kit::Error {
    use aster_cli_kit::{Error, ErrorKind};
    let kind = match error.downcast_ref::<ax_workspace::Error>() {
        Some(
            ax_workspace::Error::Withdrawn
            | ax_workspace::Error::LiveIdentityMismatch
            | ax_workspace::Error::LivePolicyMismatch,
        ) => ErrorKind::Denied,
        Some(ax_workspace::Error::InvalidNodeIdentity) => ErrorKind::Usage,
        _ => ErrorKind::Failure,
    };
    Error::new(kind, format!("{error:#}"))
}
