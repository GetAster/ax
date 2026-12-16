//! Native Windows provisioning for `ax deploy ssh`.
//!
//! The deployment runs these hidden subcommands inside the installed release
//! binary over SSH; they are the Windows counterpart of `provision/user.rs`:
//!
//! * `prepare-runner` resolves the host home and paths, reuses an existing
//!   `server.json`'s identity paths when present, and creates or reuses the
//!   node key **on this host**. Only the public node id is returned.
//! * `configure-runner` reads its request from stdin, re-verifies every signed
//!   value and the current account, then writes the private credential,
//!   registration grant, discovery record and merged `server.json`.
//! * `start-host` re-runs the idempotent task registration, restarts the task
//!   and its host process, and reports the task state and log tail.
//!
//! No owner private key or namespace write secret ever reaches this machine:
//! the request carries public trust values, the host's own enrollment chain
//! and the root-signed registration grant. The Linux-only `--run-as` value is
//! ignored; the SSH account is always the runner account.

use super::lock_protocol::PROTOCOL;
use super::*;
use crate::platform::principal::PlatformPrincipal;
use crate::platform::windows::ProcessCreation;
use crate::runner_config::transport;
use crate::runner_config::windows_config::{self, GeneratedConfig, HostConfig};
use crate::shared::unix_now as now;
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The profile whose paths deployment manages. `ax admin setup` uses the
/// default profile too, which is what makes a pre-existing configuration
/// mergeable (or refusable) instead of silently replaced.
const PROFILE: &str = "default";

#[derive(Debug)]
struct Lock {
    path: PathBuf,
    pid: u32,
    created_at_ms: u64,
}
impl Drop for Lock {
    fn drop(&mut self) {
        let claim = (self.pid, self.created_at_ms);
        // Release only the claim this process still owns. A fast pre-check
        // avoids bouncing a foreign claim; the helper verifies again after the
        // atomic rename, which is what closes the delete-at-canonical window.
        if !read_lock_owner(&self.path).is_some_and(|owner| owner.claim() == claim) {
            return;
        }
        release_lock_claim(&self.path, claim);
    }
}

/// Rename the canonical claim aside, verify the moved owner, and delete the
/// aside only when it is the claim being released. A takeover landing after
/// the rename owns the fresh canonical name; a foreign claim moved by the
/// rename (a takeover that landed before it) is restored, or left named aside
/// if the canonical name was re-claimed, but never deleted.
fn release_lock_claim(path: &Path, claim: (u32, u64)) {
    let released = released_lock_path(path);
    if std::fs::rename(path, &released).is_err() {
        return;
    }
    if read_lock_owner(&released).is_some_and(|owner| owner.claim() == claim) {
        let _ = std::fs::remove_file(released.join(PROTOCOL.owner_file));
        let _ = std::fs::remove_dir(&released);
    } else {
        let _ = std::fs::rename(&released, path);
    }
}

/// A unique sibling name used while releasing a claim. Renaming the canonical
/// directory first means a release can never delete a takeover's new claim.
fn released_lock_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    parent.join(format!(
        "{}{}-{stamp}",
        PROTOCOL.released_prefix,
        std::process::id()
    ))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockOwner {
    pid: u32,
    /// When the lock directory was claimed, Unix-epoch milliseconds.
    created_at_ms: u64,
    /// The owning process's own creation time, used to detect PID reuse.
    #[serde(default)]
    process_created_at_ms: Option<u64>,
}

impl LockOwner {
    fn claim(&self) -> (u32, u64) {
        (self.pid, self.created_at_ms)
    }

    /// A record that can name a real claim. A zero PID is not a process
    /// (`OpenProcess(0)` fails as Gone), a zero claim time is not a claim, and
    /// a recorded zero creation time mismatches every real process; treating
    /// any of them as evidence of death would take over a lock that may be
    /// held. Such a record is unverifiable, never stale.
    fn is_well_formed(&self) -> bool {
        self.pid > 0 && self.created_at_ms > 0 && self.process_created_at_ms != Some(0)
    }
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn lock_refusal(path: &Path, detail: &str) -> Error {
    Error::new(
        ErrorKind::Usage,
        format!(
            "another ax deployment owns this host; wait for it to finish (lock at {} — if the provisioning process is gone, remove it): {detail}",
            path.display()
        ),
    )
}

fn write_lock_owner(path: &Path, owner: &LockOwner) -> Result<()> {
    crate::platform::private::save_private(
        &path.join(PROTOCOL.owner_file),
        &serde_json::to_vec(owner)?,
    )
    .map_err(Into::into)
}

fn read_lock_owner(path: &Path) -> Option<LockOwner> {
    let bytes = crate::files::read_bounded(
        &path.join(PROTOCOL.owner_file),
        PROTOCOL.owner_record_max_bytes as usize,
        true,
    )
    .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whether the recorded owner can still be working. Verified liveness wins
/// over age: a PID that exists with a matching creation time (or with no
/// recorded creation time) is live no matter how old the claim is, so a long
/// or wedged run is never displaced. A dead PID or a reused PID (the recorded
/// creation time differs beyond the tolerance) is stale. A PID whose creation
/// time cannot be read is not proof of death: it blocks until manual
/// intervention (fail-closed), matching the removal side.
fn lock_owner_is_live(owner: &LockOwner) -> bool {
    lock_owner_is_live_at(
        owner,
        crate::platform::windows::process_creation_state(owner.pid),
    )
}

fn lock_owner_is_live_at(owner: &LockOwner, creation: ProcessCreation) -> bool {
    if !owner.is_well_formed() {
        // A malformed record proves neither death nor liveness: block.
        return true;
    }
    match creation {
        ProcessCreation::Time(created) => owner.process_created_at_ms.is_none_or(|recorded| {
            recorded.abs_diff(created) <= PROTOCOL.creation_skew_tolerance_ms
        }),
        ProcessCreation::Gone => false,
        ProcessCreation::Unavailable => true,
    }
}

fn lock_directory_age_ms(path: &Path, now_ms: u64) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let created = modified.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
    Some(now_ms.saturating_sub(created))
}

fn identity(value: &str) -> Result<[u8; 32]> {
    aster_exec::policy::parse_node_id(value)
        .ok_or_else(|| Error::usage("expected a canonical public identity"))
}

fn localappdata() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| Error::usage("cannot determine LOCALAPPDATA"))
}

fn userprofile() -> Result<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::usage("cannot determine USERPROFILE"))
}

/// `%LOCALAPPDATA%\ax`, the installer-managed root.
fn install_root() -> Result<PathBuf> {
    let base = localappdata()?.join("ax");
    crate::platform::private::private_dir(&base)?;
    Ok(base)
}

/// A prepared lock directory whose owner record is already written. It is
/// moved into the canonical `.provision-lock` name atomically, so a contender
/// never observes a fresh lock before its claim exists. An unused preparation
/// is removed on drop.
struct PreparedClaim {
    path: PathBuf,
    armed: bool,
}

impl PreparedClaim {
    fn new(base: &Path, owner: &LockOwner) -> Result<Self> {
        let path = base.join(format!(
            "{}{}-{}",
            PROTOCOL.claim_prefix, owner.pid, owner.created_at_ms
        ));
        // A leftover from an interrupted preparation of this same process and
        // claim time cannot be a live holder.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).map_err(|error| lock_refusal(&path, &error.to_string()))?;
        let claim = Self { path, armed: true };
        // On failure the armed guard removes the preparation directory.
        write_lock_owner(&claim.path, owner)?;
        Ok(claim)
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreparedClaim {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// A lock directory's owner record as it exists on disk. A present record that
/// cannot be read is distinct from an absent one: only absence is evidence of
/// an ownerless (crashed or pre-owner-record) lock.
enum LockClaimRead {
    Missing,
    Owner(LockOwner),
    Unreadable,
}

impl LockClaimRead {
    fn label(&self) -> String {
        match self {
            Self::Owner(owner) => {
                format!("pid {} created at {} ms", owner.pid, owner.created_at_ms)
            }
            Self::Missing => "no owner record".to_owned(),
            Self::Unreadable => "an unreadable owner record".to_owned(),
        }
    }
}

/// Whether the moved directory is still the claim that was inspected. An
/// unreadable record never compares equal: a read failure is not proof that
/// the directory is the old ownerless lock, and deleting it on that assumption
/// would delete a fresh live claim.
fn is_expected_claim(actual: &LockClaimRead, expected: Option<&LockOwner>) -> bool {
    match (actual, expected) {
        (LockClaimRead::Missing, None) => true,
        (LockClaimRead::Owner(actual), Some(expected)) => actual.claim() == expected.claim(),
        _ => false,
    }
}

fn read_lock_claim(path: &Path) -> LockClaimRead {
    // A `.provision-lock` that exists but is not a directory cannot carry a
    // real owner record: it is a foreign artifact, not an absent
    // (age-recoverable) lock. The removal side refuses it in place; mirror
    // that instead of renaming it aside.
    if std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_dir()) {
        return LockClaimRead::Unreadable;
    }
    let owner = path.join(PROTOCOL.owner_file);
    if std::fs::symlink_metadata(&owner).is_err() {
        return LockClaimRead::Missing;
    }
    match read_bounded(&owner, PROTOCOL.owner_record_max_bytes as usize, true)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<LockOwner>(&bytes).ok())
    {
        Some(owner) if owner.is_well_formed() => LockClaimRead::Owner(owner),
        // An unparseable or malformed record is never evidence of an ownerless
        // lock: the caller refuses in place instead of recovering it by age.
        Some(_) | None => LockClaimRead::Unreadable,
    }
}

/// Rename a lock judged stale aside and prove it is still the claim that was
/// inspected before using it.
///
/// Inspection and takeover are separate steps, so a concurrent crash-retry can
/// replace the lock in between. Renaming first makes only one contender win the
/// old directory, but the loser must not delete the winner's fresh live lock:
/// re-read the named-aside owner and, on any mismatch, rename it back and
/// refuse. A fresh lock is always a prepared claim carrying its owner record,
/// so an ownerless directory on both sides is the same crashed/old lock, not a
/// winner inside a create-then-write window.
fn take_over_stale_lock(path: &Path, expected: Option<&LockOwner>, now: u64) -> Result<PathBuf> {
    let taken = path.with_file_name(format!(
        "{}{}-{now}",
        PROTOCOL.taken_prefix,
        std::process::id()
    ));
    std::fs::rename(path, &taken).map_err(|error| lock_refusal(path, &error.to_string()))?;
    let actual = read_lock_claim(&taken);
    if is_expected_claim(&actual, expected) {
        return Ok(taken);
    }
    Err(restore_mismatched_claim(path, &taken, &actual))
}

/// The moved directory is not the claim that was inspected: another contender
/// replaced the lock between inspection and move. Put it back so that
/// contender keeps its lock. If a third contender claimed the canonical name
/// in the restore window, the moved claim cannot be restored by this process:
/// retry while the name is free again, then fail loudly naming BOTH claims and
/// leave the moved claim at the named-aside path. The moved claim is never
/// deleted, and this contender refuses to proceed, so it cannot run beside the
/// claim that owns the canonical name.
fn restore_mismatched_claim(path: &Path, taken: &Path, actual: &LockClaimRead) -> Error {
    for attempt in 0..3 {
        if std::fs::rename(taken, path).is_ok() {
            return lock_refusal(path, "the lock changed while it was being taken over");
        }
        let occupant = read_lock_claim(path);
        if !matches!(&occupant, LockClaimRead::Missing) || attempt == 2 {
            return lock_refusal(
                path,
                &format!(
                    "the lock changed while it was being taken over and the moved claim could not be restored (moved claim: {}; canonical claim: {}); the moved claim is left at {}",
                    actual.label(),
                    occupant.label(),
                    taken.display()
                ),
            );
        }
    }
    lock_refusal(path, "the lock changed while it was being taken over")
}

/// Claim the per-host provisioning lock. A live owner is refused with the
/// lock path and manual recovery. A stale lock — a dead or reused PID, or a
/// lock directory with NO owner record older than the bound — is renamed
/// aside, verified still stale, recorded, and replaced. A lock whose owner
/// record is present but unreadable or malformed is refused in place and
/// never moved: age recovers only an absent record, and a malformed one may
/// belong to a live holder. The replacement is a fully prepared claim moved
/// in atomically, so no contender can observe a lock without its owner
/// record.
fn acquire_lock(base: &Path) -> Result<Lock> {
    let path = base.join(PROTOCOL.lock_directory);
    let mine = LockOwner {
        pid: std::process::id(),
        created_at_ms: now_ms()?,
        process_created_at_ms: crate::platform::windows::current_process_creation_time_ms(),
    };
    let mut claim = PreparedClaim::new(base, &mine)?;
    for _ in 0..3 {
        // Windows lets a directory rename replace an existing regular file,
        // so a file-shaped `.provision-lock` would be silently deleted by the
        // prepared-claim move before any staleness decision. Refuse the shape
        // in place first.
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_dir()) {
            return Err(lock_refusal(
                &path,
                "the lock is present but unreadable (not a directory); if the provisioning process is confirmed gone, remove the lock manually",
            ));
        }
        match std::fs::rename(&claim.path, &path) {
            Ok(()) => {
                claim.disarm();
                let owner = read_lock_owner(&path);
                if owner.as_ref().map(LockOwner::claim) != Some(mine.claim()) {
                    // The canonical directory is not ours in this state (only a
                    // third party falsely judging our claim stale can reach it);
                    // leave it untouched for its owner.
                    return Err(lock_refusal(&path, "the lock claim could not be verified"));
                }
                return Ok(Lock {
                    path,
                    pid: mine.pid,
                    created_at_ms: mine.created_at_ms,
                });
            }
            // A directory rename cannot replace an existing directory: the
            // canonical name is held by another claim.
            Err(_) if path.exists() => {}
            Err(error) => return Err(lock_refusal(&path, &error.to_string())),
        }
        let existing = read_lock_claim(&path);
        let now = now_ms()?;
        let expected = match &existing {
            LockClaimRead::Owner(owner) => Some(owner),
            // Only an ABSENT owner record is recovered by age: it is the shape
            // of a crash between creating the directory and recording the
            // owner, or an interrupted removal claim.
            LockClaimRead::Missing => None,
            // A present record that cannot be read or interpreted is not an
            // ownerless lock. Refuse without moving it: it may belong to a
            // live holder, and the age bound is not evidence of anything.
            LockClaimRead::Unreadable => {
                return Err(lock_refusal(
                    &path,
                    "the owner record is present but unreadable or malformed; if the provisioning process is confirmed gone, remove the lock manually",
                ));
            }
        };
        let live = match expected {
            Some(owner) => lock_owner_is_live(owner),
            None => match lock_directory_age_ms(&path, now) {
                Some(age) => age <= PROTOCOL.ownerless_fresh_bound_ms,
                None => return Err(lock_refusal(&path, "the lock cannot be inspected")),
            },
        };
        if live {
            let detail = if expected.is_some() {
                "the recorded owner is still running"
            } else {
                "another process holds a fresh lock without an owner record (a removal or an interrupted claim)"
            };
            return Err(lock_refusal(&path, detail));
        }
        let taken = take_over_stale_lock(&path, expected, now)?;
        if let Some(owner) = expected {
            let record = json!({
                "taken_over_at_ms": now,
                "by_pid": mine.pid,
                "owner": owner,
            });
            let written = serde_json::to_vec(&record)
                .map_err(Error::from)
                .and_then(|bytes| {
                    crate::platform::private::save_private(
                        &base.join(PROTOCOL.takeover_file),
                        &bytes,
                    )
                    .map_err(Into::into)
                });
            if let Err(error) = written {
                // Do not leak the named-aside directory or silently skip the
                // takeover record: the next retry must see a consistent state.
                let _ = std::fs::remove_dir_all(&taken);
                return Err(error);
            }
        }
        let _ = std::fs::remove_dir_all(&taken);
        // The prepared claim is still intact; retry the atomic move. A
        // contender that claimed the name first produces a live-owner refusal
        // on the next inspection.
    }
    Err(lock_refusal(
        &path,
        "the lock changed while it was being taken over",
    ))
}

fn deployment_record_path(base: &Path) -> PathBuf {
    base.join("deployment.json")
}

fn read_bounded(path: &Path, limit: usize, secret: bool) -> Result<Vec<u8>> {
    crate::files::read_bounded(path, limit, secret).map_err(Into::into)
}

fn read_request() -> Result<WindowsConfigure> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(Error::usage("bootstrap request too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::usage("invalid bootstrap configuration"))
}

/// The path set `prepare-runner` resolves: either the documented defaults or
/// the retained configuration's identity paths.
struct Paths {
    home: PathBuf,
    state_directory: PathBuf,
    config_path: PathBuf,
    node_key_file: PathBuf,
    registration_grant_file: PathBuf,
    credential_file: PathBuf,
    discovery_file: PathBuf,
    launcher: PathBuf,
    host_log: PathBuf,
}

fn resolve_paths(base: &Path) -> Result<Paths> {
    let home = userprofile()?;
    let ax_home = home.join(".ax");
    let state = ax_home.join("messaging").join(PROFILE);
    let mut paths = Paths {
        home: home.clone(),
        state_directory: state.clone(),
        config_path: base.join("server.json"),
        node_key_file: ax_home.join("keys").join(format!("{PROFILE}.node.key")),
        registration_grant_file: ax_home
            .join("keys")
            .join(format!("{PROFILE}.registration-grant.json")),
        credential_file: ax_home
            .join("keys")
            .join(format!("{PROFILE}.enrollment.chain")),
        discovery_file: state.join("discovery.json"),
        launcher: base.join("bin").join("ax.cmd"),
        host_log: base.join("host.log"),
    };
    if std::fs::symlink_metadata(&paths.config_path).is_ok() {
        // A retained configuration fixes the identity paths. Reuse them rather
        // than inventing a second identity; configure still merges by exact
        // identity and refuses a different root or account.
        let config = HostConfig::load(&paths.config_path)?;
        paths.state_directory = config.state_directory.clone();
        paths.node_key_file = config.node_key_file.clone();
        paths.registration_grant_file = config.messaging.grant_file.clone();
        paths.discovery_file = config.messaging.discovery_file.clone();
        if let Some(facts) = config.transport()? {
            paths.credential_file = facts.credential_file.clone();
        }
    }
    Ok(paths)
}

fn prepared_value(paths: &Paths, node_id: &str, account: &str) -> WindowsPrepared {
    WindowsPrepared {
        node_id: node_id.to_owned(),
        account: account.to_owned(),
        home: paths.home.to_string_lossy().into_owned(),
        state_directory: paths.state_directory.to_string_lossy().into_owned(),
        config_path: paths.config_path.to_string_lossy().into_owned(),
        node_key_file: paths.node_key_file.to_string_lossy().into_owned(),
        registration_grant_file: paths.registration_grant_file.to_string_lossy().into_owned(),
        credential_file: paths.credential_file.to_string_lossy().into_owned(),
        discovery_file: paths.discovery_file.to_string_lossy().into_owned(),
        launcher: paths.launcher.to_string_lossy().into_owned(),
        host_log: paths.host_log.to_string_lossy().into_owned(),
    }
}

fn prepare(base: &Path) -> Result<Value> {
    let paths = resolve_paths(base)?;
    crate::platform::private::private_dir(
        paths
            .state_directory
            .parent()
            .ok_or_else(|| Error::usage("Windows host state directory has no parent directory"))?,
    )?;
    let keys = paths
        .node_key_file
        .parent()
        .ok_or_else(|| Error::usage("Windows host node key path has no parent directory"))?
        .to_path_buf();
    crate::platform::private::private_dir(&keys)?;
    crate::platform::private::private_dir(&paths.state_directory)?;
    let config_exists = std::fs::symlink_metadata(&paths.config_path).is_ok();
    let secret = if std::fs::symlink_metadata(&paths.node_key_file).is_ok() {
        let text = String::from_utf8(read_bounded(&paths.node_key_file, 128, true)?)
            .map_err(|_| Error::usage("invalid node key"))?;
        aster_keystore::RootSecret::from_bytes(identity(text.trim())?)
    } else {
        if config_exists {
            return Err(Error::new(
                ErrorKind::Denied,
                "configuration records a node key that is missing; refusing identity replacement",
            ));
        }
        let secret = aster_keystore::RootSecret::generate()?;
        aster_keystore::write_secret_file(
            &paths.node_key_file,
            &zeroize::Zeroizing::new(hex::encode(secret.as_bytes())),
        )?;
        secret
    };
    let node_id = secret.public_key_hex();
    let principal = PlatformPrincipal::current()?;
    let account = principal.windows_sid().ok_or_else(|| {
        Error::new(
            ErrorKind::Denied,
            "Windows provisioning requires a Windows account principal",
        )
    })?;
    let prepared = prepared_value(&paths, &node_id, account);
    let record = deployment_record_path(base);
    let value = serde_json::to_value(&prepared)?;
    if std::fs::symlink_metadata(&record).is_ok() {
        let previous: Value = serde_json::from_slice(&read_bounded(&record, 65536, true)?)?;
        if previous != value {
            return Err(Error::new(
                ErrorKind::Denied,
                "runner identity/account changed; explicit migration required",
            ));
        }
    } else {
        crate::platform::private::save_private(&record, &serde_json::to_vec(&prepared)?)?;
    }
    Ok(value)
}

fn retained_record(base: &Path) -> Result<WindowsPrepared> {
    let path = deployment_record_path(base);
    if std::fs::symlink_metadata(&path).is_err() {
        return Err(Error::usage(
            "no prepared runner record; run deploy prepare-runner first",
        ));
    }
    Ok(serde_json::from_slice(&read_bounded(&path, 65536, true)?)?)
}

fn configure(base: &Path) -> Result<Value> {
    let request = read_request()?;
    let prepared = retained_record(base)?;
    let root = identity(&request.root)?;
    let node = identity(&prepared.node_id)?;
    // The account and node key must be the ones the owner pinned.
    let principal = PlatformPrincipal::current()?;
    if principal.windows_sid() != Some(prepared.account.as_str()) {
        return Err(Error::new(
            ErrorKind::Denied,
            "the current Windows account differs from the prepared account",
        ));
    }
    let key_text = String::from_utf8(read_bounded(
        &real_path(&prepared.node_key_file),
        128,
        true,
    )?)
    .map_err(|_| Error::usage("invalid node key"))?;
    let secret = aster_keystore::RootSecret::from_bytes(identity(key_text.trim())?);
    if secret.public_key_hex() != prepared.node_id {
        return Err(Error::new(
            ErrorKind::Denied,
            "runner key differs from prepared identity",
        ));
    }
    // Validate the registration grant against the retained authority first.
    let grant_path = real_path(&prepared.registration_grant_file);
    let previous = if std::fs::symlink_metadata(&grant_path).is_ok() {
        Some(serde_json::from_slice(&read_bounded(
            &grant_path,
            65536,
            true,
        )?)?)
    } else {
        None
    };
    let config_path = real_path(&prepared.config_path);
    let config_exists = std::fs::symlink_metadata(&config_path).is_ok();
    crate::messaging::provisioning::validate(
        &request.registration_grant,
        root,
        node,
        previous.as_ref(),
    )?;
    crate::deploy::bootstrap::verify_credential(
        &hex::encode(root),
        &request.audience,
        request.credential.trim(),
        &prepared.node_id,
        now()?,
    )
    .map_err(|_| {
        Error::new(
            ErrorKind::Denied,
            "host credential does not match runner trust, identity or validity",
        )
    })?;
    let state = real_path(&prepared.state_directory);
    crate::platform::private::private_dir(&state)?;
    let messaging = crate::messaging::provisioning::MessagingConfig {
        grant_file: grant_path.clone(),
        inbox: state.join("inbox.db"),
        registration_socket: state.join("registration.sock"),
        registration_principal: principal.for_storage(),
        discovery_file: real_path(&prepared.discovery_file),
    };
    let generated = GeneratedConfig {
        state_directory: state.clone(),
        root_public_key: request.root.clone(),
        node_key_file: real_path(&prepared.node_key_file),
        messaging: messaging.clone(),
        transport: transport::deployment(
            request.bind_address.clone(),
            request.namespace.clone(),
            request.audience.clone(),
            real_path(&prepared.credential_file),
            request.disable_relays,
            request.disable_discovery,
        ),
    };
    // Merge as a preflight: it is the refusal point for a different root,
    // account or messaging identity, and it writes nothing. The signed
    // authority is written first and the configuration last, so an
    // interruption between the two writes can never leave a configuration
    // claiming authority that the retry then refuses to replace. A host
    // retaining this deployment's own unchanged configuration is the one case
    // a missing grant is accepted: the configuration is not foreign, and this
    // run rewrites the authority it names.
    let config_plan = windows_config::plan(&config_path, &generated)?;
    if previous.is_none() && config_exists && config_plan.changed {
        return Err(Error::new(
            ErrorKind::Denied,
            "recorded registration authority is missing",
        ));
    }
    let grant_bytes = serde_json::to_vec(&request.registration_grant)?;
    let grant_changed = std::fs::symlink_metadata(&grant_path).is_err()
        || read_bounded(&grant_path, 65536, true)? != grant_bytes;
    crate::platform::private::save_private(&grant_path, &grant_bytes)?;
    let credential_path = real_path(&prepared.credential_file);
    let credential_changed = std::fs::symlink_metadata(&credential_path).is_err()
        || read_bounded(&credential_path, 65536, true)? != request.credential.as_bytes();
    crate::platform::private::save_private(&credential_path, request.credential.as_bytes())?;
    write_discovery(
        &real_path(&prepared.discovery_file),
        crate::messaging::keys::PublicKey(root),
        crate::messaging::keys::PublicKey(node),
        &messaging,
        &principal,
    )?;
    // The configuration names the signed files written above, so it is
    // committed last and atomically.
    windows_config::commit(&config_path, &config_plan)?;
    Ok(json!({
        "configured": true,
        "changed": config_plan.changed || grant_changed || credential_changed,
        "node_id": prepared.node_id,
        "account": prepared.account,
    }))
}

fn real_path(value: &str) -> PathBuf {
    PathBuf::from(value)
}

/// Write the discovery record for this host's local endpoint.
///
/// The installed pipe secret is read from the record being replaced, before
/// the replacement write. That record is the only place a live endpoint's
/// derived pipe name is recorded, so generating the secret after the write
/// would rename the running service; a redeploy of a retained configuration
/// must revisit the same endpoint.
fn write_discovery(
    path: &Path,
    root: crate::messaging::keys::PublicKey,
    node: crate::messaging::keys::PublicKey,
    messaging: &crate::messaging::provisioning::MessagingConfig,
    principal: &PlatformPrincipal,
) -> Result<()> {
    let discovery = crate::messaging::provisioning::Discovery {
        version: crate::messaging::provisioning::DISCOVERY_VERSION,
        root,
        node,
        registration_socket: messaging.registration_socket.clone(),
        registration_principal: principal.for_storage(),
        pipe_secret: crate::messaging::provisioning::Discovery::retained_pipe_secret(path),
    };
    crate::platform::private::save_private(path, &serde_json::to_vec(&discovery)?)
        .map_err(Into::into)
}

pub(super) async fn run(action: Action) -> Result<Value> {
    let base = install_root()?;
    let _lock = acquire_lock(&base)?;
    match action {
        // `--run-as` is Linux system-mode only; the SSH account is always the
        // Windows runner account, so the value is deliberately ignored.
        Action::Prepare(_) => prepare(&base),
        Action::Configure => configure(&base),
        Action::Start => crate::deploy::services::windows::start().await,
        Action::Address => Err(Error::usage(
            "the Windows host publishes its routing address itself; no address step is needed",
        )),
    }
}
