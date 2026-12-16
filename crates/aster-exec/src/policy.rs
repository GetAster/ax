//! Exec grants from exact-root Docs records, with local denial watermarks.

use ax_runtime::sdk::{AuthorId, Doc, NamespaceId, RootRecordRead, RootRecordReader};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Mutex;

/// Namespace prefix of root-authored Exec grant records.
pub const EXEC_GRANT_PREFIX: &[u8] = b"aster/exec/v1/grants/";
/// Largest serialized grant record accepted by the reader.
pub const MAX_GRANT_BYTES: usize = 64 * 1024;
/// A grant issued at most this far in the future still applies, so modest
/// clock skew between the root and a target does not deny fresh grants.
pub const MAX_ISSUED_AT_SKEW_SECONDS: u64 = 60;
const GRANTS: TableDefinition<&str, &[u8]> = TableDefinition::new("exec_grants_v1");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("exec_grant_meta_v1");

/// Whether the root currently grants or revokes this authority.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatusV1 {
    /// The grant can confer authority during its validity window.
    Active,
    /// The grant records denial at this revision.
    Revoked,
}

/// Individual operation that a grant or credential scope can authorize.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ExecOperationV1 {
    /// List targets or read their capabilities.
    Discover,
    /// Admit and start a new job.
    Submit,
    /// Read retained job status.
    Status,
    /// Read retained job output.
    Output,
    /// Subscribe to job state and output.
    Watch,
    /// Request cancellation of a job.
    Cancel,
}

/// The umbrella scope carries all six operations, still bounded by the host.
pub const EXEC_SCOPE: &str = "aster.exec";
impl ExecOperationV1 {
    /// Operations covered by the umbrella Exec scope.
    pub const ALL: [Self; 6] = [
        Self::Discover,
        Self::Submit,
        Self::Status,
        Self::Output,
        Self::Watch,
        Self::Cancel,
    ];
    /// Return the credential scope for this operation.
    pub fn scope(self) -> &'static str {
        match self {
            Self::Discover => "aster.exec.discover",
            Self::Submit => "aster.exec.submit",
            Self::Status => "aster.exec.status",
            Self::Output => "aster.exec.output",
            Self::Watch => "aster.exec.watch",
            Self::Cancel => "aster.exec.cancel",
        }
    }
}

/// Root-authored authorization for one caller and execution target.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecGrantV1 {
    /// Version of the root-authored grant record.
    pub version: u32,
    /// Identity of the root issuing the grant.
    pub issuer: String,
    /// Fleet audience to which the grant applies.
    pub audience: String,
    /// Caller identity to which the grant applies.
    pub caller: String,
    /// Execution target to which the grant applies.
    pub target: String,
    /// Monotonic revision within this caller and target pair.
    pub revision: u64,
    /// Issue time in seconds since the Unix epoch.
    pub issued_at: u64,
    /// Beginning of the validity window in Unix seconds, when set.
    pub not_before: Option<u64>,
    /// End of the validity window in Unix seconds, when set.
    pub expires_at: Option<u64>,
    /// Whether this revision grants or revokes authority.
    pub status: GrantStatusV1,
    /// Execution account alias authorized by this grant.
    pub account_alias: String,
    /// Execution profiles the caller may select.
    pub profiles: Vec<String>,
    /// Operations conferred by this grant.
    pub operations: Vec<ExecOperationV1>,
    /// Working-directory scope required by the profile.
    pub cwd_roots: Vec<String>,
    /// Zero means no execution deadline ceiling.
    pub max_timeout_ms: u64,
    /// Maximum retained-output budget in bytes.
    pub max_output_bytes: u64,
    /// Whether to cancel running jobs when this authority is revoked.
    pub cancel_on_revocation: bool,
    /// Denial revision this grant explicitly reauthorizes, when required.
    pub reauthorizes_revision: Option<u64>,
    /// On-behalf-of submissions under this grant must carry an action chain
    /// whose leaf binds the exact request digest (single-use authority).
    #[serde(default)]
    pub require_request_digest: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    grant: Option<ExecGrantV1>,
    denial_watermark: Option<u64>,
    /// Once root policy exists, removal must never re-enable credential access.
    #[serde(default)]
    root_seen: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    version: u32,
    root: [u8; 32],
    namespace: [u8; 32],
    audience: String,
}

/// Failure to load, validate or apply an Exec grant.
#[derive(Debug)]
pub enum GrantError {
    /// The record has an invalid encoding or fields.
    InvalidRecord,
    /// The record does not belong to the pinned namespace, root or audience.
    WrongContext,
    /// The revision is older than the retained decision.
    Stale,
    /// The same revision already names different grant content.
    Conflict,
    /// The grant must explicitly reauthorize the retained denial revision.
    ReauthorizationRequired,
    /// The authoritative policy cannot currently be read.
    PolicyUnavailable,
    /// The current policy does not confer the requested authority.
    Denied,
    /// The local grant cache could not be read or updated.
    Storage(String),
}
impl std::fmt::Display for GrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Exec grant: {self:?}")
    }
}
impl std::error::Error for GrantError {}
fn storage(error: impl std::fmt::Display) -> GrantError {
    GrantError::Storage(error.to_string())
}
// The root revision rules and the duplicate-key JSON check are the
// library's (aster_root_record kinds revision_check, rejection_check and
// validate_json), reached through the SDK's typed functions.
fn check_root_revision(
    previous_revision: Option<u64>,
    denial_watermark: Option<u64>,
    incoming_revision: u64,
    same_content: bool,
    required_predecessor: Option<u64>,
    reauthorizes_revision: Option<u64>,
) -> Result<bool, GrantError> {
    use ax_runtime::sdk::authority::RevisionDecision;
    match ax_runtime::sdk::authority::check_root_revision(
        previous_revision,
        denial_watermark,
        incoming_revision,
        same_content,
        required_predecessor,
        reauthorizes_revision,
    )
    .map_err(storage)?
    {
        RevisionDecision::Changed => Ok(true),
        RevisionDecision::Unchanged => Ok(false),
        RevisionDecision::Stale => Err(GrantError::Stale),
        RevisionDecision::Conflict => Err(GrantError::Conflict),
        RevisionDecision::ReauthorizationRequired => Err(GrantError::ReauthorizationRequired),
    }
}

fn should_record_rejection(
    previous_revision: Option<u64>,
    denial_watermark: Option<u64>,
    rejected_revision: u64,
) -> Result<bool, GrantError> {
    ax_runtime::sdk::authority::should_record_rejection(
        previous_revision,
        denial_watermark,
        rejected_revision,
    )
    .map_err(storage)
}

fn validate_root_record_json(bytes: &[u8]) -> Result<(), GrantError> {
    use ax_runtime::sdk::authority::RecordError;
    match ax_runtime::sdk::authority::validate_root_record_json(bytes) {
        Ok(()) => Ok(()),
        Err(RecordError::Other(error)) => Err(storage(error)),
        Err(_) => Err(GrantError::InvalidRecord),
    }
}

/// Parse a canonical node identity: exactly 64 lowercase hex characters.
pub fn parse_node_id(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

fn identity(text: &str) -> Result<[u8; 32], GrantError> {
    parse_node_id(text).ok_or(GrantError::InvalidRecord)
}

/// Longest forwarded user principal (`iss|sub`) an Exec grant can name.
pub const MAX_USER_PRINCIPAL_BYTES: usize = 512;
/// Domain separator for a user principal's grant subject.
const USER_SUBJECT_CONTEXT: &str = "aster-exec grant subject v1: forwarded user principal";

/// Whether `text` is a forwarded user principal, `iss|sub`, as the core
/// derives it from an `aster-on-behalf-of` token (`aster::rpc::identity`):
/// both parts non-empty, no control characters, at most
/// [`MAX_USER_PRINCIPAL_BYTES`]. It is never a node identity, and never
/// starts with a node identity followed by `/`, so it cannot be mistaken for
/// an `actor/principal` authority key.
pub fn is_user_principal(text: &str) -> bool {
    let Some((issuer, subject)) = text.split_once('|') else {
        return false;
    };
    let ambiguous =
        text.len() > 64 && text.as_bytes()[64] == b'/' && parse_node_id(&text[..64]).is_some();
    !issuer.is_empty()
        && !subject.is_empty()
        && text.len() <= MAX_USER_PRINCIPAL_BYTES
        && !text.chars().any(char::is_control)
        && !ambiguous
}

/// The 32-byte subject a grant is stored under: a node's own identity, or a
/// domain-separated BLAKE3 hash of a forwarded user principal (`iss|sub`).
/// The grant still names the principal in `caller`, and every check compares
/// that text, so the hash only locates the record.
pub fn grant_subject(principal: &str) -> Option<[u8; 32]> {
    if let Some(node) = parse_node_id(principal) {
        return Some(node);
    }
    is_user_principal(principal)
        .then(|| blake3::derive_key(USER_SUBJECT_CONTEXT, principal.as_bytes()))
}

fn subject(text: &str) -> Result<[u8; 32], GrantError> {
    grant_subject(text).ok_or(GrantError::InvalidRecord)
}

/// Build the root document key for exactly this caller and target.
pub fn grant_key(caller: &[u8; 32], target: &[u8; 32]) -> Vec<u8> {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(caller);
    pair[32..].copy_from_slice(target);
    let mut key = EXEC_GRANT_PREFIX.to_vec();
    key.extend_from_slice(blake3::hash(&pair).to_hex().as_bytes());
    key
}

fn key_text(caller: &[u8; 32], target: &[u8; 32]) -> String {
    // The prefix and the BLAKE3 hex digest are both ASCII.
    grant_key(caller, target)
        .into_iter()
        .map(char::from)
        .collect()
}

/// Shared by concurrent refreshes: Docs reads need no lock, and each
/// read-modify-write of a stored grant runs under `apply`.
pub struct ExecGrantStore {
    database: redb::Database,
    reader: RootRecordReader,
    context: Context,
    authenticated: Mutex<BTreeSet<String>>,
    apply: Mutex<()>,
}

impl ExecGrantStore {
    /// The one audience every grant in this store carries.
    pub fn audience(&self) -> &str {
        &self.context.audience
    }

    /// Open the grant cache pinned to the given root, namespace and audience.
    pub fn open(
        path: &Path,
        root: [u8; 32],
        namespace: [u8; 32],
        audience: String,
    ) -> Result<Self, GrantError> {
        if audience.is_empty() {
            return Err(GrantError::WrongContext);
        }
        fs::create_dir_all(path.parent().ok_or(GrantError::WrongContext)?).map_err(storage)?;
        if !path.exists() {
            let mut options = OpenOptions::new();
            options.create_new(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(path).map_err(storage)?;
        }
        let database = redb::Database::create(path).map_err(storage)?;
        let context = Context {
            version: 1,
            root,
            namespace,
            audience,
        };
        let write = database.begin_write().map_err(storage)?;
        let mut meta = write.open_table(META).map_err(storage)?;
        let existing_context = meta
            .get("context")
            .map_err(storage)?
            .map(|value| value.value().to_vec());
        match existing_context {
            Some(existing) => {
                let saved: Context = serde_json::from_slice(&existing).map_err(storage)?;
                if saved.version != context.version
                    || saved.root != context.root
                    || saved.namespace != context.namespace
                    || saved.audience != context.audience
                {
                    return Err(GrantError::WrongContext);
                }
            }
            None => {
                let bytes = serde_json::to_vec(&context).map_err(storage)?;
                meta.insert("context", bytes.as_slice()).map_err(storage)?;
            }
        }
        drop(meta);
        write.open_table(GRANTS).map_err(storage)?;
        write.commit().map_err(storage)?;
        Ok(Self {
            database,
            reader: RootRecordReader::new(
                NamespaceId::from_bytes(namespace),
                AuthorId::from_hex(hex::encode(root)),
                MAX_GRANT_BYTES as u64,
            )
            .map_err(storage)?,
            context,
            authenticated: Mutex::new(BTreeSet::new()),
            apply: Mutex::new(()),
        })
    }

    fn read_stored(&self, key: &str) -> Result<Stored, GrantError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(GRANTS).map_err(storage)?;
        match table.get(key).map_err(storage)? {
            Some(value) => serde_json::from_slice(value.value()).map_err(storage),
            None => Ok(Stored {
                grant: None,
                denial_watermark: None,
                root_seen: false,
            }),
        }
    }

    fn write_stored(&self, key: &str, stored: &Stored) -> Result<(), GrantError> {
        let bytes = serde_json::to_vec(stored).map_err(storage)?;
        let mut write = self.database.begin_write().map_err(storage)?;
        write
            .set_durability(redb::Durability::Immediate)
            .map_err(storage)?;
        write
            .open_table(GRANTS)
            .map_err(storage)?
            .insert(key, bytes.as_slice())
            .map_err(storage)?;
        write.commit().map_err(storage)
    }

    fn validate(&self, key: &[u8], grant: &ExecGrantV1) -> Result<(), GrantError> {
        let caller = subject(&grant.caller)?;
        let target = identity(&grant.target)?;
        if key != grant_key(&caller, &target)
            || grant.version != 1
            || identity(&grant.issuer)? != self.context.root
            || grant.audience != self.context.audience
            || grant.revision == 0
            || grant.issued_at > grant.expires_at.unwrap_or(u64::MAX)
            || grant
                .not_before
                .is_some_and(|nbf| grant.expires_at.is_some_and(|exp| nbf >= exp))
            || grant.account_alias.is_empty()
            || grant.account_alias.len() > 64
            || !grant
                .account_alias
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || grant.profiles.is_empty()
            || grant.operations.is_empty()
            || grant.cwd_roots.is_empty()
            || grant.profiles.len() > 32
            || grant.operations.len() > 6
            || grant.cwd_roots.len() > 32
            // First qualified backend always cancels on authority loss.
            // Reject an unsupported weaker policy rather than silently ignore it.
            || !grant.cancel_on_revocation
            || grant.max_output_bytes == 0
        {
            return Err(GrantError::InvalidRecord);
        }
        if serde_json::to_vec(grant).map_err(storage)?.len() > MAX_GRANT_BYTES {
            return Err(GrantError::InvalidRecord);
        }
        Ok(())
    }

    fn observe(&self, key: String, grant: ExecGrantV1) -> Result<(), GrantError> {
        self.validate(key.as_bytes(), &grant)?;
        let mut stored = self.read_stored(&key)?;
        let old = stored.grant.as_ref();
        let old_needs_reauthorization = old.is_some_and(|old| {
            grant.status == GrantStatusV1::Active
                && (old.status != GrantStatusV1::Active
                    || old.expires_at.is_some_and(|exp| grant.issued_at >= exp))
        });
        let required_predecessor = if grant.status == GrantStatusV1::Active {
            old.filter(|_| old_needs_reauthorization)
                .map(|old| old.revision)
                .or(stored.denial_watermark)
        } else {
            None
        };
        let changed = check_root_revision(
            old.map(|old| old.revision),
            stored.denial_watermark,
            grant.revision,
            old == Some(&grant),
            required_predecessor,
            grant.reauthorizes_revision,
        )?;
        if changed {
            stored.grant = Some(grant);
            stored.denial_watermark = None;
            self.write_stored(&key, &stored)?;
        }
        crate::unpoisoned(self.authenticated.lock()).insert(key);
        Ok(())
    }

    fn observe_invalid_binding(&self, key: &str, bytes: &[u8]) -> Result<(), GrantError> {
        #[derive(Deserialize)]
        struct Binding {
            issuer: String,
            audience: String,
            caller: String,
            target: String,
            revision: u64,
        }
        let Ok(binding) = serde_json::from_slice::<Binding>(bytes) else {
            return Ok(());
        };
        if identity(&binding.issuer).ok() != Some(self.context.root)
            || binding.audience != self.context.audience
            || subject(&binding.caller)
                .ok()
                .zip(identity(&binding.target).ok())
                .is_none_or(|(caller, target)| key.as_bytes() != grant_key(&caller, &target))
        {
            return Ok(());
        }
        let mut stored = self.read_stored(key)?;
        if should_record_rejection(
            stored.grant.as_ref().map(|g| g.revision),
            stored.denial_watermark,
            binding.revision,
        )? {
            stored.denial_watermark = Some(binding.revision);
            self.write_stored(key, &stored)?;
        }
        Ok(())
    }

    /// Read and apply the exact-root leaf for one caller and target.
    pub async fn refresh_one(
        &self,
        doc: &Doc,
        caller: &[u8; 32],
        target: &[u8; 32],
    ) -> Result<(), GrantError> {
        let read = self.read_leaf(doc, caller, target).await?;
        self.apply_leaf(caller, target, read)
    }

    /// Read the exact-root leaf from the local Docs replica. Changes nothing.
    pub async fn read_leaf(
        &self,
        doc: &Doc,
        caller: &[u8; 32],
        target: &[u8; 32],
    ) -> Result<RootRecordRead, GrantError> {
        self.reader
            .read_exact(doc, grant_key(caller, target))
            .await
            .map_err(storage)
    }

    /// Apply a leaf read. Every refresh reauthenticates the exact-root leaf:
    /// a missing, pending, unreadable or invalid leaf cannot renew an earlier
    /// positive authorization in this process. May fsync.
    pub fn apply_leaf(
        &self,
        caller: &[u8; 32],
        target: &[u8; 32],
        read: RootRecordRead,
    ) -> Result<(), GrantError> {
        let _apply = crate::unpoisoned(self.apply.lock());
        self.apply_leaf_locked(caller, target, read)
    }

    fn apply_leaf_locked(
        &self,
        caller: &[u8; 32],
        target: &[u8; 32],
        read: RootRecordRead,
    ) -> Result<(), GrantError> {
        let key = key_text(caller, target);
        crate::unpoisoned(self.authenticated.lock()).remove(&key);
        let RootRecordRead::Available(bytes) = read else {
            return Ok(());
        };
        let grant = if validate_root_record_json(&bytes).is_ok() {
            serde_json::from_slice::<ExecGrantV1>(&bytes).ok()
        } else {
            None
        };
        let Some(grant) = grant else {
            self.observe_invalid_binding(&key, &bytes)?;
            return Err(GrantError::InvalidRecord);
        };
        if let Err(error) = self.observe(key.clone(), grant) {
            self.observe_invalid_binding(&key, &bytes)?;
            return Err(error);
        }
        Ok(())
    }

    /// Include tombstones: a deleted root grant is not permission to fall back.
    pub async fn root_entry_exists(
        &self,
        doc: &Doc,
        caller: &[u8; 32],
        target: &[u8; 32],
    ) -> Result<bool, GrantError> {
        doc.entry_exists(
            &AuthorId::from_hex(hex::encode(self.context.root)),
            grant_key(caller, target),
        )
        .await
        .map_err(storage)
    }

    /// `None` means positively absent locally, with no previously observed root
    /// policy. Every other absence/error remains a denial or unavailable policy.
    pub fn lookup_leaf(
        &self,
        caller: &[u8; 32],
        target: &[u8; 32],
        exists: bool,
        read: Result<RootRecordRead, GrantError>,
        now: u64,
    ) -> Result<Option<ExecGrantV1>, GrantError> {
        let _apply = crate::unpoisoned(self.apply.lock());
        let key = key_text(caller, target);
        let present = exists
            || matches!(
                read,
                Ok(RootRecordRead::Available(_) | RootRecordRead::Pending)
            );
        let mut stored = self.read_stored(&key)?;
        if present && !stored.root_seen {
            stored.root_seen = true;
            self.write_stored(&key, &stored)?;
        }
        let read = read?;
        let pending = matches!(read, RootRecordRead::Pending);
        // An entry the root wrote and the replica no longer holds, with no
        // marker at the key itself, was removed by a prefix deletion, whose
        // one marker sits at the prefix: the same deletion as a per-key one.
        let deleted = matches!(read, RootRecordRead::Absent)
            && (exists || stored.root_seen || stored.grant.is_some());
        if let Err(GrantError::Storage(detail)) = self.apply_leaf_locked(caller, target, read) {
            return Err(GrantError::Storage(detail));
        }
        // Any other content failure recorded its denial barrier for
        // root_grant.
        if deleted {
            // The root deleted what it wrote here: a definite denial.
            return Err(GrantError::Denied);
        }
        match self.root_grant(caller, target, now) {
            // The newest root statement is still downloading: unknown,
            // unless this store already holds a definite denial.
            Err(GrantError::Denied)
                if pending && self.read_stored(&key)?.denial_watermark.is_some() =>
            {
                Err(GrantError::Denied)
            }
            _ if pending => Err(GrantError::PolicyUnavailable),
            other => other,
        }
    }

    /// The caller's usable grant. `Denied` is definite: no grant, a revoked
    /// or out-of-validity grant, or a newer root statement that could not be
    /// applied. `PolicyUnavailable` means the leaf was not reauthenticated in
    /// this process, so the answer is unknown.
    pub fn grant_for(
        &self,
        caller: &[u8; 32],
        target: &[u8; 32],
        now: u64,
    ) -> Result<ExecGrantV1, GrantError> {
        self.root_grant(caller, target, now)?
            .ok_or(GrantError::Denied)
    }

    /// Return the currently usable root grant from authenticated local state.
    /// Absence is distinct from a retained denial.
    pub fn root_grant(
        &self,
        caller: &[u8; 32],
        target: &[u8; 32],
        now: u64,
    ) -> Result<Option<ExecGrantV1>, GrantError> {
        let key = key_text(caller, target);
        let stored = self.read_stored(&key)?;
        if stored.denial_watermark.is_some() {
            return Err(GrantError::Denied);
        }
        let Some(grant) = stored.grant else {
            return if stored.root_seen {
                Err(GrantError::Denied)
            } else {
                Ok(None)
            };
        };
        if !crate::unpoisoned(self.authenticated.lock()).contains(&key) {
            return Err(GrantError::PolicyUnavailable);
        }
        if grant.status != GrantStatusV1::Active
            || grant.issued_at > now.saturating_add(MAX_ISSUED_AT_SKEW_SECONDS)
            || grant.not_before.is_some_and(|nbf| now < nbf)
            || grant.expires_at.is_some_and(|exp| now >= exp)
        {
            return Err(GrantError::Denied);
        }
        Ok(Some(grant))
    }
}
