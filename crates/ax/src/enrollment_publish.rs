//! An isolated publication session for root and enrollment records.
//!
//! Root publications use a separate, briefly enrolled node so blob transfers
//! cannot be routed to the profile's live client broker. The root signs
//! through a memory-only Docs author ([`Writer::root`]): the owner's
//! publisher store keeps the root's records but never its secret, and a copy
//! an older ax left there is removed when a session opens. An observer uses
//! its enrolled identity. Each namespace is reconciled before reading and
//! synchronized after writing.
//!
//! One publication at a time owns a profile's publisher store, under
//! `publish.lock`. A command waits up to [`INTERACTIVE_LOCK_WAIT`] for it; the
//! broker's promotion worker only tries it, and its session is best effort
//! ([`Session::start_best_effort`]): an unreachable runner is reported, not
//! fatal.
//!
//! The node is an SDK `AsterServer` with no services of its own: it serves
//! the library's baseline services, answers the replicas' Docs and blob
//! requests, and holds the enrollment that admits them.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use ax_runtime::sdk::{self, AuthorId, Doc, NodeAddr, NodeId};
use fs2::FileExt;

use crate::files::read_bounded;
pub(super) use crate::shared::unix_now;

/// Replicas download a record's content after its metadata; keep serving
/// briefly after delivery, since the session cannot observe the downloads.
const CONTENT_SERVE_GRACE: Duration = Duration::from_secs(5);
const SYNC_BUDGET: Duration = Duration::from_secs(15);
/// How long a command waits for another root publication of the same
/// profile, such as an hourly promotion pass, to release `publish.lock`.
pub(crate) const INTERACTIVE_LOCK_WAIT: Duration = Duration::from_secs(120);
const BUSY: &str = "another root publication owns this profile; retry after it completes";

/// The profile's root publication lock, held for a whole publication. Shared
/// so a library call that must outlive a dropped future can hold it too.
pub(crate) type PublishLock = Arc<crate::files::LockedFile>;

fn open_lock(owner: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(owner.join("publish.lock"))?)
}

/// Take `<owner>/publish.lock`, waiting up to `wait` for the publication that
/// holds it.
pub(crate) async fn lock_publisher(owner: &Path, wait: Duration) -> Result<PublishLock> {
    let file = open_lock(owner)?;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if file.try_lock_exclusive().is_ok() {
            return Ok(Arc::new(crate::files::LockedFile(file)));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(ErrorKind::Unavailable, BUSY));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Take `<owner>/publish.lock` only if no publication holds it.
pub(crate) fn try_lock_publisher(owner: &Path) -> Result<Option<PublishLock>> {
    let file = open_lock(owner)?;
    Ok(file
        .try_lock_exclusive()
        .ok()
        .map(|()| Arc::new(crate::files::LockedFile(file))))
}

/// Who signs a session's records.
pub(crate) struct Writer {
    id: AuthorId,
    /// The root's memory-only author; `None` for an author the node's store
    /// already holds, such as an observer's own key.
    root: Option<sdk::RootAuthor>,
}

impl Writer {
    /// The root, held in memory for this node only, after removing any copy
    /// of its secret an older ax persisted in the node's store. Removal is
    /// idempotent: a store without a copy is left as it is.
    pub(crate) async fn root(
        node: &sdk::Node,
        secret: &[u8; 32],
        pinned: &[u8; 32],
    ) -> Result<Self> {
        let id = AuthorId::from_hex(hex::encode(pinned));
        node.docs().delete_author(&id).await.map_err(|error| {
            Error::new(
                ErrorKind::Failure,
                format!("cannot remove the root author copy from the publisher store: {error}"),
            )
        })?;
        let root = node.docs().open_root_author(
            &sdk::SecretKey::from_bytes(*secret),
            &sdk::PublicKey::from_bytes(*pinned),
        )?;
        Ok(Self {
            id,
            root: Some(root),
        })
    }

    /// An author already held in the node's store.
    pub(crate) fn imported(id: AuthorId) -> Self {
        Self { id, root: None }
    }

    pub(crate) fn id(&self) -> &AuthorId {
        &self.id
    }

    /// The memory-only root author, for a library operation that signs as the root.
    pub(crate) fn root_author(&self) -> Option<&sdk::RootAuthor> {
        self.root.as_ref()
    }

    /// Write `value` at `key` durably as this author.
    pub(crate) async fn put(
        &self,
        doc: &Doc,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<()> {
        match &self.root {
            Some(root) => {
                doc.set_bytes_durable_as_root_author(root, key, value)
                    .await?
            }
            None => doc.set_bytes_durable(&self.id, key, value).await?,
        };
        Ok(())
    }
}

/// A policy replica a best-effort session could not reach, and why.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct Unreached {
    pub(crate) peer: String,
    pub(crate) error: String,
}

/// A session's node over the publisher store, and the publication lock that
/// keeps every other session out of that store.
///
/// Dropped without an awaited shutdown (an error path), the node shuts down
/// in the background and the lock is released only once it has: the next
/// session takes the lock after the store is closed, never while this node
/// still holds the database.
struct Serving {
    /// `None` once it has been shut down.
    server: Option<sdk::rpc::AsterServer>,
    lock: PublishLock,
}

impl Serving {
    /// Stop serving and shut the node down, flushing its store. The SDK
    /// reports no shutdown failure.
    async fn shut_down(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
    }
}

impl Drop for Serving {
    /// Without a runtime the server's own drop stops serving.
    fn drop(&mut self) {
        if let Some(server) = self.server.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let lock = self.lock.clone();
            runtime.spawn(async move {
                server.shutdown().await;
                drop(lock);
            });
        }
    }
}

pub(crate) struct Session {
    serving: Serving,
    root: [u8; 32],
    writer: Writer,
    peers: Vec<NodeId>,
    /// A best-effort session's end: every network step fits before it.
    deadline: Option<tokio::time::Instant>,
    audience: String,
    fleet_namespace: [u8; 32],
}

/// How a session takes the lock and treats its peers.
enum Mode {
    /// A command: wait for the lock; every peer must answer.
    Interactive,
    /// The promotion worker: it took the lock without waiting and read the
    /// root secret; keep the peers that answer.
    BestEffort {
        lock: PublishLock,
        root: zeroize::Zeroizing<[u8; 32]>,
        deadline: tokio::time::Instant,
    },
}

/// Where to dial one `--peer`: an `aster1…` address carries the node id and
/// its direct addresses (and relay); `<id>@<ip:port>[,…]` names them; a bare
/// node id takes the profile's `exec_direct_addresses` for it. The profile's
/// addresses are added to any the argument carries.
pub(super) fn peer_addr(
    peer: &str,
    configured: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<NodeAddr> {
    let peer = peer.trim();
    let (node_id, relay_url, mut direct) = if peer.starts_with("aster1") {
        let addr = sdk::Ticket::from_base58(peer)
            .and_then(|ticket| ticket.to_node_addr())
            .map_err(|e| Error::usage(format!("peer {peer}: not a valid aster1 address: {e}")))?;
        (
            addr.node_id.into_string(),
            addr.relay_url,
            addr.direct_addresses,
        )
    } else if let Some((id, addresses)) = peer.split_once('@') {
        let direct: Vec<String> = addresses
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .collect();
        for address in &direct {
            address.parse::<std::net::SocketAddr>().map_err(|_| {
                Error::usage(format!("peer {peer}: {address} is not an ip:port address"))
            })?;
        }
        (id.to_owned(), None, direct)
    } else {
        (peer.to_owned(), None, Vec::new())
    };
    hex32(&node_id, "peer node id")?;
    for address in configured.get(&node_id).into_iter().flatten() {
        if !direct.contains(address) {
            direct.push(address.clone());
        }
    }
    Ok(NodeAddr {
        node_id: NodeId::from_hex(node_id),
        relay_url,
        direct_addresses: direct,
    })
}

pub(super) fn hex32(value: &str, what: &str) -> Result<[u8; 32]> {
    let bytes: [u8; 32] = hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::usage(format!("{what} must be 64 lowercase hex characters")))?;
    if hex::encode(bytes) != value {
        return Err(Error::usage(format!(
            "{what} must be 64 lowercase hex characters"
        )));
    }
    Ok(bytes)
}

/// Read an owner-only namespace write secret and check it names `namespace`.
pub(super) fn namespace_secret(path: &Path, namespace: &[u8; 32]) -> Result<[u8; 32]> {
    let bytes = zeroize::Zeroizing::new(read_bounded(path, 128, true)?);
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::usage("namespace secret must contain hex"))?
        .trim();
    let secret = hex32(text, "namespace secret")?;
    if sdk::NamespaceSecret::from_bytes(secret).id().to_bytes() != *namespace {
        return Err(Error::new(
            ErrorKind::Denied,
            "namespace write secret does not match the namespace",
        ));
    }
    Ok(secret)
}

/// The `code` in the details of a session start that failed on one policy
/// replica, which name the replica.
const REPLICA_FAILED: &str = "policy_replica_failed";

/// A session start that failed on policy replica `replica`, naming it in
/// the details as well as the message.
pub(crate) fn replica_failed(replica: &str, detail: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Unavailable,
        format!("policy replica {replica}: {detail}"),
    )
    .with_details(serde_json::json!({"code": REPLICA_FAILED, "replica": replica}))
}

/// The policy replica a session start failed on, from the error's details.
pub(crate) fn failed_replica(error: &Error) -> Option<&str> {
    let details = error.details()?;
    (details["code"] == REPLICA_FAILED)
        .then(|| details["replica"].as_str())
        .flatten()
}

impl Session {
    pub(crate) fn server(&self) -> &sdk::rpc::AsterServer {
        self.serving
            .server
            .as_ref()
            .expect("a session is shut down only by consuming it")
    }

    pub(crate) fn node(&self) -> &sdk::Node {
        self.server().node()
    }

    /// The policy replicas this session enrolled with, by node id.
    pub(crate) fn peers(&self) -> &[NodeId] {
        &self.peers
    }

    /// Who signs this session's records.
    pub(crate) fn writer(&self) -> &Writer {
        &self.writer
    }

    /// The publication lock, for a library call that must hold it until it settles.
    pub(crate) fn lock(&self) -> PublishLock {
        self.serving.lock.clone()
    }

    pub(crate) fn root(&self) -> &[u8; 32] {
        &self.root
    }
    pub(crate) fn audience(&self) -> &str {
        &self.audience
    }
    pub(crate) fn fleet_namespace(&self) -> &[u8; 32] {
        &self.fleet_namespace
    }

    /// Start the session writing as `author` (an observer's key) instead of
    /// the root; the root's private key is not needed. Waits up to
    /// [`INTERACTIVE_LOCK_WAIT`] for another publication of the profile, and
    /// fails unless every peer answers.
    pub(crate) async fn start_as(
        ctx: &Ctx,
        fleet_namespace: &str,
        audience: &str,
        peer: &[String],
        author: Option<zeroize::Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        Self::start(
            ctx,
            fleet_namespace,
            audience,
            peer,
            author,
            Mode::Interactive,
        )
        .await
        .map(|(session, _)| session)
    }

    /// The promotion worker's root session under `lock`, which the caller
    /// took without waiting, signing with `root`, which it read from the
    /// keystore. Keeps the peers that enroll and fails only when none does;
    /// returns those it could not reach. Every network step of the session
    /// is bounded to end by `deadline`.
    pub(crate) async fn start_best_effort(
        ctx: &Ctx,
        fleet_namespace: &str,
        audience: &str,
        peer: &[String],
        lock: PublishLock,
        root: zeroize::Zeroizing<[u8; 32]>,
        deadline: tokio::time::Instant,
    ) -> Result<(Self, Vec<Unreached>)> {
        Self::start(
            ctx,
            fleet_namespace,
            audience,
            peer,
            None,
            Mode::BestEffort {
                lock,
                root,
                deadline,
            },
        )
        .await
    }

    /// The budget of one network step: [`SYNC_BUDGET`], cut to what is left
    /// before the session's deadline.
    fn step_budget(deadline: Option<tokio::time::Instant>) -> Duration {
        match deadline {
            None => SYNC_BUDGET,
            Some(deadline) => SYNC_BUDGET
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .max(Duration::from_millis(1)),
        }
    }

    /// The profile's publisher store: `<home>/enroll-publisher/<profile>`.
    pub(crate) fn owner_dir(ctx: &Ctx, profile: &str) -> Result<std::path::PathBuf> {
        let owner = ctx.home.join("enroll-publisher").join(profile);
        #[cfg(not(unix))]
        std::fs::create_dir_all(&owner)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&owner)?;
            let meta = std::fs::symlink_metadata(&owner)?;
            if !meta.is_dir() || meta.uid() != crate::platform::euid() {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "invalid owner storage directory",
                ));
            }
            std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(owner)
    }

    async fn start(
        ctx: &Ctx,
        fleet_namespace: &str,
        audience: &str,
        peer: &[String],
        author: Option<zeroize::Zeroizing<[u8; 32]>>,
        mode: Mode,
    ) -> Result<(Self, Vec<Unreached>)> {
        let cfg = aster_config::load(&ctx.home)?;
        let profile = cfg.selected_profile_name(ctx.profile.as_deref());
        aster_config::validate_profile_name(&profile)?;
        let settings = cfg
            .profiles
            .get(&profile)
            .ok_or_else(|| Error::usage("selected profile does not exist"))?;
        let root_hex = settings.root_pubkey.as_ref().ok_or_else(|| {
            Error::new(ErrorKind::Denied, "selected profile has no root public key")
        })?;
        let root = hex32(root_hex, "profile root public key")?;
        let root_publication = author.is_none();
        let (lock, author, deadline) = match mode {
            Mode::Interactive => (None, author, None),
            Mode::BestEffort {
                lock,
                root,
                deadline,
            } => (Some(lock), Some(root), Some(deadline)),
        };
        let author_secret = match author {
            Some(secret) => secret,
            None => {
                let secret = aster_keystore::KeyStore::open(&ctx.home)?
                    .get(&profile)?
                    .ok_or_else(|| crate::root_key_missing(&profile, false))?;
                if secret.public_key_hex() != *root_hex {
                    return Err(Error::new(
                        ErrorKind::Denied,
                        "root private key does not match the selected profile",
                    ));
                }
                zeroize::Zeroizing::new(*secret.as_bytes())
            }
        };
        let fleet_namespace = hex32(fleet_namespace, "fleet namespace")?;
        let owner = Self::owner_dir(ctx, &profile)?;
        let best_effort = lock.is_some();
        let lock = match lock {
            Some(lock) => lock,
            None => lock_publisher(&owner, INTERACTIVE_LOCK_WAIT).await?,
        };
        let (node_key, credential) = if root_publication {
            // A live broker owns the profile's node key. Publication must have
            // its own endpoint identity so blob requests reach this process.
            root_transport(&author_secret, audience, unix_now()?)?
        } else {
            let credential_path = settings.exec_credential_file.as_ref().ok_or_else(|| {
                Error::usage(
                    "publisher profile requires exec_credential_file for its enrolled node identity",
                )
            })?;
            if !credential_path.is_absolute() {
                return Err(Error::usage("exec_credential_file must be absolute"));
            }
            let credential = zeroize::Zeroizing::new(String::from_utf8(read_bounded(
                credential_path,
                65536,
                true,
            )?)?);
            let node_key = {
                let path = ctx.home.join("keys").join(format!("{profile}.node.key"));
                let bytes = zeroize::Zeroizing::new(read_bounded(&path, 128, true)?);
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| Error::usage("node key must contain hex"))?;
                hex32(text.trim(), "node key")?
            };
            (node_key, credential)
        };
        let mut addrs = std::collections::BTreeMap::new();
        for peer in peer {
            let addr = peer_addr(peer, &settings.exec_direct_addresses)?;
            addrs
                .entry(addr.node_id.as_str().to_owned())
                .and_modify(|known: &mut NodeAddr| {
                    for address in &addr.direct_addresses {
                        if !known.direct_addresses.contains(address) {
                            known.direct_addresses.push(address.clone());
                        }
                    }
                    if known.relay_url.is_none() {
                        known.relay_url = addr.relay_url.clone();
                    }
                })
                .or_insert(addr);
        }
        // The peers are this session's policy replicas. A registered peer
        // whose credential has lapsed presents none, and this session admits
        // it only from a registration it holds; naming the peer as a replica
        // lets the session fetch the fleet document from it first.
        let ids: Vec<NodeId> = addrs.values().map(|addr| addr.node_id.clone()).collect();
        let replicas = addrs
            .values()
            .map(|addr| Ok(sdk::Ticket::from_node_addr(addr, sdk::Credential::Open)?.to_base58()?))
            .collect::<Result<Vec<_>>>()?;
        let mut config = crate::node_config()?;
        config.storage_path = Some(owner.join("node"));
        config.secret_key = Some(sdk::SecretKey::from_bytes(node_key));
        config.hook_failure_mode = sdk::HookFailureMode::FailClosed;
        config.root_pubkey = Some(sdk::PublicKey::from_bytes(root));
        config.enrollment_credential_chain = Some(credential.trim().to_owned());
        config.enrollment.audience = Some(audience.to_owned());
        config.enrollment.fleet_namespace = Some(hex::encode(fleet_namespace));
        config.enrollment.state_path = Some(owner.join("enrollment.json"));
        config.enrollment.policy = Some(serde_json::json!("tolerate_stale_policy"));
        config.enrollment.replicas = replicas;
        // A store that holds no root records yet needs one replica to answer
        // before the node starts, so an unreachable peer surfaces here.
        let server = sdk::rpc::AsterServer::builder()
            .config(config)
            .start()
            .await
            .map_err(|error| {
                Error::new(
                    ErrorKind::Unavailable,
                    format!("the root publication session could not start: {error}"),
                )
            })?;
        // From here every early return drops `serving`, which keeps the lock
        // until the node has shut down.
        let serving = Serving {
            server: Some(server),
            lock,
        };
        let node = serving.server.as_ref().expect("just started").node();
        let mut peers = Vec::new();
        let mut unreached = Vec::new();
        // Each peer enrolls within the budget; a best-effort session asks
        // them all at once and keeps those that answer.
        let enrolled = futures_util::future::join_all(addrs.into_values().map(|addr| async move {
            let id = addr.node_id.clone();
            let routed = !addr.direct_addresses.is_empty() || addr.relay_url.is_some();
            // Later Docs syncs dial the replica by id: let them reuse the route.
            if routed {
                node.add_node_addr(addr.clone())?;
            }
            let unreachable = |detail: String| {
                let error = replica_failed(id.as_str(), detail);
                if routed {
                    error
                } else {
                    error.with_hint(
                        "no direct address is known for it, so it was looked up by discovery; a \
                         server with relay disabled is reachable only at its direct address: pass \
                         --peer with its aster1… address (or <node id>@<ip:port>), or set \
                         exec_direct_addresses for it in the profile",
                    )
                }
            };
            tokio::time::timeout(Self::step_budget(deadline), node.enroll(&addr))
                .await
                .map_err(|_| unreachable("publisher enrollment deadline exceeded".into()))?
                .map_err(|e| unreachable(e.to_string()))?;
            Ok::<_, Error>(id)
        }))
        .await;
        for (outcome, id) in enrolled.into_iter().zip(&ids) {
            match outcome {
                Ok(id) => peers.push(id),
                Err(error) if best_effort => unreached.push(Unreached {
                    peer: id.as_str().to_owned(),
                    error: error.message().to_owned(),
                }),
                Err(error) => return Err(error),
            }
        }
        if best_effort && peers.is_empty() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "no deployed runner answered: {}",
                    unreached
                        .iter()
                        .map(|u| u.error.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ));
        }
        let writer = if root_publication {
            Writer::root(node, &author_secret, &root).await?
        } else {
            Writer::imported(
                node.docs()
                    .import_author(&sdk::SecretKey::from_bytes(*author_secret))
                    .await?,
            )
        };
        Ok((
            Self {
                writer,
                serving,
                root,
                peers,
                deadline,
                audience: audience.to_owned(),
                fleet_namespace,
            },
            unreached,
        ))
    }

    /// Open a namespace this session writes as the root, then reconcile it
    /// with every replica so later reads see the current records.
    pub(crate) async fn writable(&self, namespace: &[u8; 32], secret_file: &Path) -> Result<Doc> {
        let doc = self.writable_local(namespace, secret_file).await?;
        doc.sync_with_timeout(&self.peers, SYNC_BUDGET).await?;
        Ok(doc)
    }

    /// Open a namespace this session writes as the root from the publisher
    /// store alone, without reconciling it: a membership document, whose one
    /// authoritative copy is the publisher store (D6). Runners neither
    /// replicate it nor let a session reconcile it.
    pub(crate) async fn writable_local(
        &self,
        namespace: &[u8; 32],
        secret_file: &Path,
    ) -> Result<Doc> {
        let secret = namespace_secret(secret_file, namespace)?;
        Ok(self
            .node()
            .docs()
            .open_or_import_write_namespace(sdk::NamespaceSecret::from_bytes(secret))
            .await?)
    }

    /// As [`writable`](Self::writable), reconciling with each peer
    /// separately: returns the peers it could not reach instead of failing.
    pub(crate) async fn writable_each(
        &self,
        namespace: &[u8; 32],
        secret_file: &Path,
    ) -> Result<(Doc, Vec<Unreached>)> {
        let secret = namespace_secret(secret_file, namespace)?;
        let doc = self
            .node()
            .docs()
            .open_or_import_write_namespace(sdk::NamespaceSecret::from_bytes(secret))
            .await?;
        let unreached = self.reconcile_each(&doc).await;
        Ok((doc, unreached))
    }

    /// Synchronize `doc` with each peer separately, in one bounded concurrent
    /// round; returns the peers it could not reach.
    pub(crate) async fn reconcile_each(&self, doc: &Doc) -> Vec<Unreached> {
        let rounds = futures_util::future::join_all(self.peers.iter().map(|peer| async move {
            doc.sync_with_timeout(std::slice::from_ref(peer), Self::step_budget(self.deadline))
                .await
                .map_err(|error| Unreached {
                    peer: peer.as_str().to_owned(),
                    error: error.to_string(),
                })
        }))
        .await;
        rounds.into_iter().filter_map(|round| round.err()).collect()
    }

    /// The root's current record at `key`, waiting for content the metadata
    /// sync named. Never reads another author's entry.
    pub(crate) async fn read_root(&self, doc: &Doc, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let deadline = tokio::time::Instant::now() + SYNC_BUDGET;
        loop {
            match doc.get_exact(self.writer.id(), key).await {
                Ok(value) => return Ok(value),
                Err(error) if tokio::time::Instant::now() >= deadline => {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        format!("current root record is not yet readable: {error}"),
                    ));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    /// Write a root record durably. Refuses a key the root deleted, which
    /// would otherwise hide a denial.
    pub(crate) async fn put_root(&self, doc: &Doc, key: &[u8], value: Vec<u8>) -> Result<()> {
        self.refuse_tombstone(doc, key).await?;
        self.writer.put(doc, key, value).await
    }

    /// Refuse a key the root deleted, as [`put_root`](Self::put_root) does:
    /// a command that writes several records checks each before the first
    /// write, so the refusal leaves nothing half written.
    pub(crate) async fn refuse_tombstone(&self, doc: &Doc, key: &[u8]) -> Result<()> {
        if self.read_root(doc, key).await?.is_none()
            && doc.entry_exists(self.writer.id(), key).await?
        {
            return Err(Error::new(
                ErrorKind::Denied,
                "root record key has a deletion tombstone; publish an explicit revisioned record instead",
            ));
        }
        Ok(())
    }

    /// Leave read-only namespaces and shut down without delivering anything.
    pub(crate) async fn close(mut self, docs: Vec<Doc>) -> Result<()> {
        for doc in docs {
            doc.leave().await?;
        }
        self.shut_down().await;
        Ok(())
    }

    async fn shut_down(&mut self) {
        self.serving.shut_down().await;
    }

    /// Deliver every written namespace to each replica separately, keep
    /// serving briefly when at least one delivery succeeded, and shut down.
    /// Returns the replicas a namespace did not reach.
    pub(crate) async fn finish_each(mut self, docs: Vec<Doc>) -> Result<Vec<Unreached>> {
        let mut undelivered: Vec<Unreached> = Vec::new();
        for doc in &docs {
            for unreached in self.reconcile_each(doc).await {
                if !undelivered.iter().any(|known| known.peer == unreached.peer) {
                    undelivered.push(unreached);
                }
            }
        }
        if undelivered.len() < self.peers.len() {
            let grace = match self.deadline {
                Some(deadline) => CONTENT_SERVE_GRACE
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
                None => CONTENT_SERVE_GRACE,
            };
            tokio::time::sleep(grace).await;
        }
        for doc in docs {
            doc.leave().await?;
        }
        self.shut_down().await;
        Ok(undelivered)
    }

    /// Synchronize every written namespace with every replica, keep
    /// serving briefly, and shut down. Fails if any synchronization failed;
    /// a successful round does not read the records back from a replica.
    pub(crate) async fn finish(mut self, docs: Vec<Doc>) -> Result<()> {
        let mut delivered = true;
        for doc in &docs {
            delivered &= doc
                .sync_with_timeout(&self.peers, SYNC_BUDGET)
                .await
                .is_ok();
        }
        if delivered {
            tokio::time::sleep(CONTENT_SERVE_GRACE).await;
        }
        for doc in docs {
            doc.leave().await?;
        }
        self.shut_down().await;
        if !delivered {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "records were not synchronized with every policy replica; rerun the same command to retry",
            ));
        }
        Ok(())
    }
}

/// A root record's revision may only increase; an equal revision must be an
/// identical replay. Returns whether anything needs writing.
pub(super) fn check_revision(
    previous: Option<(u64, Vec<u8>)>,
    revision: u64,
    bytes: &[u8],
) -> Result<bool> {
    match previous {
        None => Ok(true),
        Some((old, old_bytes)) if old == revision && old_bytes == bytes => Ok(false),
        Some((old, _)) if revision > old => Ok(true),
        Some(_) => Err(Error::usage(
            "revision must increase; an existing revision may only be replayed with identical content",
        )),
    }
}

fn root_transport(
    root: &[u8; 32],
    audience: &str,
    now: u64,
) -> Result<([u8; 32], zeroize::Zeroizing<String>)> {
    let key = aster_keystore::RootSecret::generate()?;
    let subject = sdk::SecretKey::from_bytes(*key.as_bytes())
        .public_key()
        .to_bytes();
    let mut request = sdk::enrollment::EnrollmentIssueRequest::new(subject, audience, now + 3600);
    // Complete claim sets (not unknown). A runner reconciles the
    // observations namespace only with the root's own key or a member whose
    // scopes include the binding's write scope, the observer scope; this
    // session acts for the root under its own key, so it needs that scope
    // to read what the runners observed for review and promotion.
    request.claims = sdk::enrollment::AdmissionClaims {
        scopes: Some([ax_runtime::authority::OBSERVER_SCOPE.to_owned()].into()),
        tags: Some(Default::default()),
        attributes: Some(Default::default()),
    };
    let issued =
        sdk::enrollment::issue_credential(&sdk::SecretKey::from_bytes(*root), &request, now)?;
    let chain = issued.chain();
    Ok((*key.as_bytes(), zeroize::Zeroizing::new(chain.to_owned())))
}
