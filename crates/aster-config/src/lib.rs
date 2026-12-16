#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! The shared Aster operator configuration, `~/.ax/config.toml`: profiles
//! (root public key, @aster handle, signer, published services) and the
//! @aster service settings. Any Aster tool reads and writes it through this
//! crate, so they agree on profiles.
//!
//! The file carries a format `version`. [`load`] migrates older formats in
//! memory, one step at a time ([`MIGRATIONS`]), and refuses newer ones; the
//! next save writes the current format. A file without `version` is format
//! 0, the layout the Python CLI writes. Keys this crate does not model
//! (another tool's table, a newer field) are kept on save. Updates take an
//! exclusive lock on `config.lock` around read-modify-write, so concurrent
//! tools do not lose each other's changes.
//!
//! `AX_HOME` overrides the directory (default `~/.ax`) and
//! `AX_PROFILE` the active profile.
//!
//! ```toml
//! version = 1
//! active_profile = "prod"
//!
//! [aster_service]
//! enabled = true
//! offline_banner = true
//!
//! [profiles.prod]
//! root_pubkey = "…"
//! next_root_commitment = "…"
//! root_cadence = "6h"
//! replication_allowance = "1h"
//! email = "ops@example.com"
//! signer = "local"
//! published_services = ["svc-a", "svc-b"]
//! handle = { name = "ops", status = "verified", claimed_at = "2026-10-12T00:00:00Z" }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Environment variable overriding the operator configuration directory.
pub const HOME_ENV: &str = "AX_HOME";
/// Environment variable overriding the saved active profile.
pub const PROFILE_ENV: &str = "AX_PROFILE";
/// The format this crate writes.
pub const VERSION: i64 = 1;
const FILE: &str = "config.toml";
const LOCK: &str = "config.lock";

/// Result of reading, validating or writing operator configuration.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Configuration failures preserve both the failed operation and its cause.
#[derive(Debug)]
#[non_exhaustive]
#[deny(missing_docs)]
pub enum Error {
    /// A filesystem operation or configuration lock failed.
    Io(std::io::Error),
    /// The file could not be parsed as operator configuration.
    Decode(toml::de::Error),
    /// The configuration could not be serialized to TOML.
    Encode(toml::ser::Error),
    /// The file uses a non-integer format version.
    VersionNotInteger,
    /// The file uses a negative format version.
    NegativeVersion,
    /// The file uses the given format version, which exceeds [`VERSION`].
    NewerVersion(i64),
    /// The supplied profile name does not meet the naming rules.
    InvalidProfileName(String),
    /// The named entry under `profiles` is not a TOML table.
    ProfileNotTable(String),
    /// A configuration operation failed with a typed cause.
    Context {
        /// The operation that failed, including its path when available.
        operation: String,
        /// The failure reported by the operation.
        source: Box<Self>,
    },
}

impl Error {
    /// Return the underlying error after peeling operation context.
    pub fn root_cause(&self) -> &Self {
        let mut error = self;
        while let Self::Context { source, .. } = error {
            error = source;
        }
        error
    }

    fn at(self, operation: impl Into<String>) -> Self {
        Self::Context {
            operation: operation.into(),
            source: Box::new(self),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Decode(error) => error.fmt(f),
            Self::Encode(error) => error.fmt(f),
            Self::VersionNotInteger => f.write_str("`version` must be an integer"),
            Self::NegativeVersion => f.write_str("`version` must not be negative"),
            Self::NewerVersion(version) => write!(
                f,
                "format version {version} is newer than this tool supports ({VERSION}); upgrade Aster"
            ),
            Self::InvalidProfileName(name) => write!(
                f,
                "invalid profile name `{name}`: use 1-64 characters from a-z, 0-9, `-` and `_`"
            ),
            Self::ProfileNotTable(name) => write!(f, "profile `{name}` is not a table"),
            Self::Context { operation, .. } => f.write_str(operation),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => std::error::Error::source(error),
            Self::Decode(error) => std::error::Error::source(error),
            Self::Encode(error) => std::error::Error::source(error),
            Self::Context { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<toml::de::Error> for Error {
    fn from(error: toml::de::Error) -> Self {
        Self::Decode(error)
    }
}

impl From<toml::ser::Error> for Error {
    fn from(error: toml::ser::Error) -> Self {
        Self::Encode(error)
    }
}

/// `AX_HOME` if set, else `~/.ax`; `None` only when neither exists.
pub fn default_home() -> Option<PathBuf> {
    match std::env::var_os(HOME_ENV) {
        Some(h) if !h.is_empty() => Some(PathBuf::from(h)),
        _ => std::env::home_dir().map(|h| h.join(".ax")),
    }
}

/// Path to the operator configuration within the supplied home directory.
pub fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

/// Versioned operator settings shared by Aster tools on this machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Always [`VERSION`] after [`load`]; written as-is.
    #[serde(default)]
    pub version: i64,
    /// Profile used when neither the caller nor the environment selects one.
    #[serde(default = "default_profile_name")]
    pub active_profile: String,
    /// Settings for the @aster directory service.
    #[serde(default)]
    pub aster_service: AsterService,
    /// Saved operator identities, keyed by profile name.
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    /// Tables and keys owned by other tools or newer versions.
    #[serde(flatten)]
    pub extra: toml::Table,
}

/// The @aster directory service this machine talks to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsterService {
    /// Whether to use the directory service.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Pinned node identity for the directory service, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Preferred relay for reaching the directory service, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Whether to show a banner when the directory service is offline.
    #[serde(default = "yes")]
    pub offline_banner: bool,
    /// Directory-service fields preserved for other versions and tools.
    #[serde(flatten)]
    pub extra: toml::Table,
}

/// Defaults recorded for a verified Exec runner deployment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecRunnerDefaults {
    /// Target ID selected on the runner.
    pub target: String,
    /// Default working directory on the remote account.
    pub cwd: String,
    /// Remote execution account alias.
    pub account: String,
}

/// One operator identity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    /// Defaults saved by verified runner deployment, keyed by pinned node ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec_runner_defaults: BTreeMap<String, ExecRunnerDefaults>,
    /// Local names for remote Exec node IDs; confers no enrollment or grants.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec_nodes: BTreeMap<String, String>,
    /// Enrollment credential (a delegation chain) issued for this profile's
    /// existing node key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_credential_file: Option<PathBuf>,
    /// Pinned enrollment policy namespace (public ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_policy_namespace: Option<String>,
    /// Optional static direct addresses keyed by target node ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec_direct_addresses: BTreeMap<String, Vec<String>>,
    /// Enrollment application/fleet audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_audience: Option<String>,
    /// Hex Ed25519 root public key; the private key lives in the OS
    /// credential store, never here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pubkey: Option<String>,
    /// Pre-rotation commitment to the next root key (hex BLAKE3, see
    /// `aster trust`). With it, a statement signed by that key can replace
    /// `root_pubkey`; without it, the root cannot rotate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_root_commitment: Option<String>,
    /// Rotations applied to reach `root_pubkey`; 0 for an original root.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub root_seq: u64,
    /// The rotation statements applied to reach `root_pubkey`, oldest first
    /// (at most the latest eight). Nodes relay them to peers still on an
    /// older root; they are verified against the pin, never trusted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_rotations: Vec<String>,
    /// How often the root comes online to promote and renew, as a duration
    /// such as "6h" or "1d". Sizes persistent credentials and delegations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cadence: Option<String>,
    /// Worst-case time for a root record to reach the verifiers that matter,
    /// as a duration such as "1h".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_allowance: Option<String>,
    /// Address associated with the profile's directory claim, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Backend used to sign with this profile's root key.
    #[serde(default)]
    pub signer: Signer,
    /// Sorted and unique; see [`Profile::set_published_services`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub published_services: Vec<String>,
    /// The claimed @aster handle; absent when none has been claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<Handle>,
    /// Profile fields preserved for other versions and tools.
    #[serde(flatten)]
    pub extra: toml::Table,
}

/// Where the root private key signs from. More kinds (KMS, remote, offline)
/// arrive as variants, with a format migration if they need parameters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signer {
    /// The OS credential store on this machine.
    #[default]
    Local,
}

/// A directory handle associated with the profile's root key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Handle {
    /// The claimed handle name.
    pub name: String,
    /// Current email verification state.
    pub status: HandleStatus,
    /// When the claim was made, if recorded by the directory service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<String>,
}

/// Verification state of a claimed directory handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandleStatus {
    /// Claimed, awaiting email verification.
    Pending,
    /// The handle claim has completed verification.
    Verified,
}

fn default_profile_name() -> String {
    "default".into()
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: VERSION,
            active_profile: default_profile_name(),
            aster_service: AsterService::default(),
            profiles: BTreeMap::new(),
            extra: toml::Table::new(),
        }
    }
}

impl Default for AsterService {
    fn default() -> Self {
        Self {
            enabled: true,
            node_id: None,
            relay: None,
            offline_banner: true,
            extra: toml::Table::new(),
        }
    }
}

impl Profile {
    /// Store sorted and de-duplicated.
    pub fn set_published_services<S: Into<String>>(
        &mut self,
        services: impl IntoIterator<Item = S>,
    ) {
        let set: std::collections::BTreeSet<String> =
            services.into_iter().map(Into::into).collect();
        self.published_services = set.into_iter().collect();
    }
}

impl Config {
    /// The profile in effect: `explicit` (a `--profile` flag), else
    /// `AX_PROFILE`, else `active_profile`. Not validated; see
    /// [`Config::selected_profile`].
    pub fn selected_profile_name(&self, explicit: Option<&str>) -> String {
        explicit
            .map(str::to_string)
            .or_else(|| std::env::var(PROFILE_ENV).ok().filter(|p| !p.is_empty()))
            .unwrap_or_else(|| self.active_profile.clone())
    }

    /// [`Config::selected_profile_name`], checked by [`validate_profile_name`].
    pub fn selected_profile(&self, explicit: Option<&str>) -> Result<String> {
        let name = self.selected_profile_name(explicit);
        validate_profile_name(&name)?;
        Ok(name)
    }
}

/// Read the configuration, migrated to [`VERSION`]; a missing file is the
/// default configuration.
pub fn load(home: &Path) -> Result<Config> {
    let path = path(home);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(error) => return Err(Error::from(error).at(format!("reading {}", path.display()))),
    };
    parse(&text).map_err(|error| error.at(format!("parsing {}", path.display())))
}

/// Parse configuration text of any supported format version.
pub fn parse(text: &str) -> Result<Config> {
    let mut table: toml::Table = toml::from_str(text)?;
    let version = match table.get("version") {
        None => 0,
        Some(v) => v.as_integer().ok_or(Error::VersionNotInteger)?,
    };
    if version > VERSION {
        return Err(Error::NewerVersion(version));
    }
    let from = usize::try_from(version).map_err(|_| Error::NegativeVersion)?;
    for migrate in &MIGRATIONS[from..] {
        migrate(&mut table)?;
    }
    table.insert("version".into(), VERSION.into());
    let mut config: Config = toml::Value::Table(table).try_into()?;
    for (name, profile) in &mut config.profiles {
        validate_profile_name(name).map_err(|error| error.at(format!("profile `{name}`")))?;
        let services = std::mem::take(&mut profile.published_services);
        profile.set_published_services(services);
    }
    validate_profile_name(&config.active_profile).map_err(|error| error.at("`active_profile`"))?;
    Ok(config)
}

/// Profile names become file names and credential-store account names, so
/// every Aster tool accepts the same set: 1–64 characters from `a-z`, `0-9`,
/// `-` and `_`. Lowercase only, so names cannot collide on case-insensitive
/// file systems.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidProfileName(name.to_owned()));
    }
    Ok(())
}

/// `MIGRATIONS[n]` turns format `n` into format `n + 1`, in place.
pub const MIGRATIONS: [fn(&mut toml::Table) -> Result<()>; VERSION as usize] = [v0_to_v1];

/// Format 0 is the Python CLI's layout: empty strings for unset values,
/// `published_services` as one comma-separated string, and the handle as
/// three flat profile keys with status `unregistered` meaning none.
fn v0_to_v1(table: &mut toml::Table) -> Result<()> {
    use toml::Value;

    fn take_str(t: &mut toml::Table, key: &str) -> Option<String> {
        match t.remove(key) {
            Some(Value::String(s)) if !s.is_empty() => Some(s),
            _ => None,
        }
    }
    fn put(t: &mut toml::Table, key: &str, value: Option<String>) {
        if let Some(v) = value {
            t.insert(key.into(), Value::String(v));
        }
    }

    if let Some(Value::Table(svc)) = table.get_mut("aster_service") {
        for key in ["node_id", "relay"] {
            let v = take_str(svc, key);
            put(svc, key, v);
        }
    }
    let Some(Value::Table(profiles)) = table.get_mut("profiles") else {
        return Ok(());
    };
    for (name, profile) in profiles.iter_mut() {
        let Value::Table(p) = profile else {
            return Err(Error::ProfileNotTable(name.to_owned()));
        };
        for key in ["root_pubkey", "email"] {
            let v = take_str(p, key);
            put(p, key, v);
        }
        if let Some(services) = take_str(p, "published_services") {
            let list: Vec<Value> = services
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.into()))
                .collect();
            p.insert("published_services".into(), Value::Array(list));
        }
        let name = take_str(p, "handle");
        let status = take_str(p, "handle_status");
        let claimed_at = take_str(p, "handle_claimed_at");
        if let (Some(name), Some(status)) = (name, status.filter(|s| s != "unregistered")) {
            let mut handle = toml::Table::new();
            handle.insert("name".into(), Value::String(name));
            handle.insert("status".into(), Value::String(status));
            put(&mut handle, "claimed_at", claimed_at);
            p.insert("handle".into(), Value::Table(handle));
        }
    }
    Ok(())
}

/// Read, change and save under the configuration lock. Nothing is written
/// if `change` fails. Generic over the error so callers keep their own error
/// type (and its classification) through the closure.
pub fn update<T, E: From<Error>>(
    home: &Path,
    change: impl FnOnce(&mut Config) -> Result<T, E>,
) -> Result<T, E> {
    std::fs::create_dir_all(home)
        .map_err(|error| Error::from(error).at(format!("creating {}", home.display())))?;
    let _lock = lock(home)?;
    let mut config = load(home)?;
    let out = change(&mut config)?;
    save_locked(home, &config)?;
    Ok(out)
}

fn lock(home: &Path) -> Result<File> {
    let path = home.join(LOCK);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|error| Error::from(error).at(format!("opening {}", path.display())))?;
    file.lock()
        .map_err(|error| Error::from(error).at(format!("locking {}", path.display())))?;
    Ok(file)
}

/// Atomic replace with owner-only permissions on Unix. The caller holds the lock.
/// Written to an owner-only temporary file and flushed to disk before the
/// rename, so a crash leaves the old file or the new one, never an empty one:
/// the file records each profile's root public key.
fn save_locked(home: &Path, config: &Config) -> Result<()> {
    use std::io::Write;
    let path = path(home);
    let write = || -> Result<()> {
        let tmp = path.with_extension("toml.tmp");
        let mut config = config.clone();
        config.version = VERSION;
        let mut open = OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let mut file = open.open(&tmp)?;
        file.write_all(toml::to_string(&config)?.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        File::open(home)?.sync_all()?;
        Ok(())
    };
    write().map_err(|error| error.at(format!("saving {}", path.display())))
}
