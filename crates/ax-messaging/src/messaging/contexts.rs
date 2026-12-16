//! Host-level discovery contexts registered by the owner.
//!
//! A discovery context names harness configuration roots outside the host
//! daemon's own environment, so running sessions that never ran `ax agent
//! setup` are still discoverable. The file stores labels and absolute paths
//! only: never environment values, tokens or credentials. Both the file and
//! every root it names are validated with the same-account ownership checks
//! before discovery uses them, so a stored path cannot point the host at
//! another account's state.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::messaging::harness::{DiscoveryContext, expand_home};
use crate::platform::principal::PlatformPrincipal;

/// File name inside the messaging state directory.
pub(crate) const FILE: &str = "discovery-contexts.toml";
/// Bound on the contexts file. The nominal worst case (64 contexts with both
/// roots at the 4096-byte limit) fits; [`save`] also refuses an oversized
/// serialization before writing, so load never rejects what save produced.
const MAX_FILE_BYTES: usize = 1_048_576;
/// Bound on one label, matching [`DiscoveryContext::validate`].
const MAX_LABEL_BYTES: usize = 256;
/// Bound on registered contexts; each context is another harness listing
/// inside the whole-operation discovery budget.
const MAX_CONTEXTS: usize = 64;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    #[serde(default)]
    contexts: BTreeMap<String, Entry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claude_config_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_home: Option<PathBuf>,
}

/// One stored context: a label plus the roots it names. At least one root is
/// always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredContext {
    /// Human-facing label for this discovery context.
    pub label: String,
    /// Alternate Claude Code configuration directory for this context.
    pub claude_config_dir: Option<PathBuf>,
    /// Alternate Codex home directory for this context.
    pub codex_home: Option<PathBuf>,
}

impl RegisteredContext {
    /// The shared discovery representation for this registration.
    pub(crate) fn context(&self) -> DiscoveryContext {
        DiscoveryContext {
            label: Some(self.label.clone()),
            claude_config_dir: self.claude_config_dir.clone(),
            codex_home: self.codex_home.clone(),
        }
    }

    /// Roots in a stable order, with the harness that consumes each one.
    pub fn roots(&self) -> Vec<(&'static str, &Path)> {
        let mut roots = Vec::new();
        if let Some(root) = &self.claude_config_dir {
            roots.push(("Claude", root.as_path()));
        }
        if let Some(root) = &self.codex_home {
            roots.push(("Codex", root.as_path()));
        }
        roots
    }
}

/// The contexts file for one messaging state directory.
pub(crate) fn path(state_directory: &Path) -> PathBuf {
    state_directory.join(FILE)
}

/// Read the registered contexts. A missing file is an empty set. Structural
/// errors refuse the whole file: a partial read could silently drop a root the
/// owner believes is registered. Root ownership is validated separately, so a
/// stale root can be reported by label without hiding the other contexts.
pub fn load(state_directory: &Path) -> Result<Vec<RegisteredContext>> {
    let path = path(state_directory);
    let shown = diagnostic_path(&path);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(anyhow!("discovery contexts file {shown}: {error}")),
        Ok(_) => {}
    }
    let bytes = read_trusted(&path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| anyhow!("discovery contexts file {shown} is not UTF-8: {error}"))?;
    let document: Document = toml::from_str(text)
        .map_err(|error| anyhow!("discovery contexts file {shown} is invalid: {error}"))?;
    ensure!(
        document.version == 1,
        "discovery contexts file {shown} has an unsupported version"
    );
    ensure!(
        document.contexts.len() <= MAX_CONTEXTS,
        "too many discovery contexts; at most {MAX_CONTEXTS} are supported"
    );
    let mut contexts = Vec::with_capacity(document.contexts.len());
    let mut claimed: Vec<(&'static str, PathBuf, String)> = Vec::new();
    for (label, entry) in document.contexts {
        validate_label(&label)?;
        let context = RegisteredContext {
            label,
            claude_config_dir: entry.claude_config_dir,
            codex_home: entry.codex_home,
        };
        ensure!(
            context.claude_config_dir.is_some() || context.codex_home.is_some(),
            "discovery context `{}` names no configuration root",
            context.label
        );
        for (harness, root) in context.roots() {
            ensure!(
                root.is_absolute() && root.as_os_str().len() <= 4096,
                "discovery context `{}` {harness} root must be an absolute local path",
                context.label
            );
            // One root is probed once per harness, so a second label for the
            // same root could never select a distinct set of sessions.
            if let Some((_, _, other)) = claimed
                .iter()
                .find(|(known, path, _)| *known == harness && same_root(path, root))
            {
                return Err(anyhow!(
                    "discovery contexts `{other}` and `{}` name the same {harness} configuration root",
                    context.label
                ));
            }
            claimed.push((harness, root.to_path_buf(), context.label.clone()));
        }
        contexts.push(context);
    }
    Ok(contexts)
}

/// Persist the registered contexts through an atomic, private replacement.
/// An existing file is validated with the same trust policy as a read before
/// it is replaced, and the new file always carries the same-account policy.
pub fn save(state_directory: &Path, contexts: &[RegisteredContext]) -> Result<()> {
    ensure!(
        contexts.len() <= MAX_CONTEXTS,
        "too many discovery contexts; at most {MAX_CONTEXTS} are supported"
    );
    let mut document = Document {
        version: 1,
        contexts: BTreeMap::new(),
    };
    for context in contexts {
        document.contexts.insert(
            context.label.clone(),
            Entry {
                claude_config_dir: context.claude_config_dir.clone(),
                codex_home: context.codex_home.clone(),
            },
        );
    }
    let text = toml::to_string_pretty(&document)?;
    // Never write a file the host's reader would reject for size.
    ensure!(
        text.len() <= MAX_FILE_BYTES,
        "the discovery contexts file would exceed its {MAX_FILE_BYTES}-byte bound; remove contexts or use shorter roots"
    );
    let path = path(state_directory);
    if std::fs::symlink_metadata(&path).is_ok() {
        read_trusted(&path)?;
    }
    crate::platform::private::private_dir(state_directory).map_err(|error| {
        anyhow!(
            "discovery contexts directory {}: {error}",
            diagnostic_path(state_directory)
        )
    })?;
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let written: Result<()> = (|| {
        #[cfg(windows)]
        let mut file = crate::platform::windows::create_private_file_new(&temp)
            .map_err(|error| anyhow!("{error}"))?;
        #[cfg(not(windows))]
        let mut file = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&temp)?
        };
        use std::io::Write;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &path)?;
        Ok(())
    })();
    if let Err(error) = written {
        // A failed write, sync or rename must not leave a private orphan in
        // the daemon's state directory.
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    // NTFS journals the rename; only Unix flushes the parent entry.
    #[cfg(unix)]
    std::fs::File::open(state_directory)?.sync_all()?;
    Ok(())
}

/// Validate one configured root for same-account use. The registry pattern:
/// the named root must be a real directory owned by the principal with no
/// group or other write access; a symlink is refused. Windows has no mode
/// bits, so it substitutes the established same-account token checks.
pub(crate) fn validate_root(root: &Path, principal: &PlatformPrincipal) -> Result<()> {
    let shown = diagnostic_path(root);
    ensure!(
        root.is_absolute() && root.as_os_str().len() <= 4096,
        "{shown}: configuration root must be an absolute local path"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = principal
            .unix_uid()
            .ok_or_else(|| anyhow!("{shown}: requires a Unix account"))?;
        let metadata =
            std::fs::symlink_metadata(root).map_err(|error| anyhow!("{shown}: {error}"))?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "{shown}: configuration root must not be a symlink"
        );
        ensure!(
            metadata.is_dir(),
            "{shown}: configuration root must be a directory"
        );
        ensure!(
            metadata.uid() == uid,
            "{shown}: configuration root must be owned by this user"
        );
        ensure!(
            metadata.mode() & 0o022 == 0,
            "{shown}: configuration root must not be group- or other-writable"
        );
    }
    #[cfg(windows)]
    {
        let _ = principal;
        crate::platform::windows::verify_private_directory(root)
            .map_err(|error| anyhow!("{shown}: {error}"))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = principal;
        ensure!(
            root.is_dir(),
            "{shown}: configuration root must be a directory"
        );
    }
    Ok(())
}

/// Validate every root of one registered context, naming the label and path on
/// failure. The caller decides whether to skip the context or the command.
pub fn validate_context(context: &RegisteredContext, principal: &PlatformPrincipal) -> Result<()> {
    validate_label(&context.label)?;
    ensure!(
        context.claude_config_dir.is_some() || context.codex_home.is_some(),
        "discovery context `{}` names no configuration root",
        context.label
    );
    for (harness, root) in context.roots() {
        validate_root(root, principal).map_err(|error| {
            anyhow!(
                "discovery context `{}` {harness} root: {error}",
                context.label
            )
        })?;
    }
    Ok(())
}

/// A label is presentation and filter metadata. `default` is reserved for the
/// host's ambient configuration.
pub fn validate_label(label: &str) -> Result<()> {
    ensure!(
        !label.trim().is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.chars().any(char::is_control),
        "discovery context label is invalid"
    );
    ensure!(
        label != "default",
        "`default` names the host's ambient configuration; choose another context name"
    );
    Ok(())
}

/// Expand one owner-supplied root, refusing the relative form.
pub fn prepare_root(path: PathBuf) -> Result<PathBuf> {
    let path = expand_home(path).map_err(|error| anyhow!("{error:#}"))?;
    ensure!(
        path.is_absolute() && path.as_os_str().len() <= 4096,
        "configuration root must be an absolute local path"
    );
    Ok(path)
}

/// Whether two paths name the same configuration root. Existing paths compare
/// by canonical form; an absent path falls back to its lexical form.
pub fn same_root(left: &Path, right: &Path) -> bool {
    crate::messaging::paths::same_root(left, right)
}

/// The standard fallback root for one harness under this account, when one can
/// be determined.
pub fn standard_root(harness: &str) -> Option<PathBuf> {
    let home = crate::messaging::harness::home_directory()?;
    Some(match harness {
        "claude" => home.join(".claude"),
        "codex" => home.join(".codex"),
        _ => return None,
    })
}

/// A path rendered safely for human diagnostics: control bytes are escaped so
/// a configured root cannot inject terminal lines.
fn diagnostic_path(path: &Path) -> String {
    crate::messaging::harness::visible(&path.display().to_string())
}

/// Read the contexts file without following a symlink and without trusting a
/// file another account or a shared group can modify. Only labels and paths
/// live here, so group/other read access is not itself a secret leak; either
/// write bit is refused, matching the harness registry pattern.
fn read_trusted(path: &Path) -> Result<Vec<u8>> {
    let shown = diagnostic_path(path);
    // Windows has no mode bits: the same-account token checks established by
    // the private-state work verify the opened handle and refuse a reparse
    // point. Unix follows the harness registry pattern instead: owner equals
    // the process uid, no group/other write bit, and the open refuses a
    // symlink.
    #[cfg(windows)]
    {
        crate::files::read_bounded(path, MAX_FILE_BYTES, true)
            .map_err(|error| anyhow!("discovery contexts file {shown}: {error}"))
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|error| anyhow!("discovery contexts file {shown}: {error}"))?;
            // Verify the opened object, not a prior path lookup: a replacement
            // between an lstat and this open cannot redirect the trust check.
            let metadata = file
                .metadata()
                .map_err(|error| anyhow!("discovery contexts file {shown}: {error}"))?;
            ensure!(
                metadata.is_file(),
                "discovery contexts file {shown} must be a regular file"
            );
            ensure!(
                metadata.uid() == crate::platform::euid() && metadata.mode() & 0o022 == 0,
                "discovery contexts file {shown} must be owned by this user with no group or other write access"
            );
            ensure!(
                metadata.len() <= MAX_FILE_BYTES as u64,
                "discovery contexts file {shown} exceeds its {MAX_FILE_BYTES}-byte bound"
            );
            let mut bytes = Vec::new();
            file.take(MAX_FILE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| anyhow!("discovery contexts file {shown}: {error}"))?;
            ensure!(
                bytes.len() <= MAX_FILE_BYTES,
                "discovery contexts file {shown} exceeds its {MAX_FILE_BYTES}-byte bound"
            );
            Ok(bytes)
        }
        #[cfg(not(unix))]
        {
            crate::files::read_bounded(path, MAX_FILE_BYTES, false)
                .map_err(|error| anyhow!("discovery contexts file {shown}: {error}"))
        }
    }
}

/// One usage diagnostic with every nested path and control byte escaped.
/// Library errors (bounded reads, configuration loads) quote raw paths, so
/// sanitizing only the message prefix would leak terminal control bytes.
pub fn usage_error(message: impl std::fmt::Display) -> aster_diagnostics::Error {
    aster_diagnostics::Error::usage(crate::messaging::harness::visible(&message.to_string()))
}

/// Where the discovery contexts file lives and how the location was chosen.
#[derive(Debug)]
pub struct ContextLocation {
    /// The daemon's messaging state directory (`<state>/messaging` for a
    /// deployed host, `<home>/messaging/<profile>` for the owner broker).
    pub directory: PathBuf,
    /// The location came from a deployed host configuration. The service
    /// account may differ from this CLI account.
    pub(crate) managed: bool,
}

/// The discovery record selected with the same precedence as the local
/// endpoint resolution in the messaging CLI.
///
/// Managed sources are Unix-only: a Windows managed host keeps its state under
/// the same home layout the CLI already uses.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum DiscoverySource {
    /// `AX_MESSAGING_DISCOVERY`: an explicit endpoint record. Its host
    /// configuration is a convention, so a record without one is refused
    /// rather than written somewhere the addressed daemon does not read.
    Explicit(PathBuf),
    /// The deployed host's own record (`~/.config/ax/messaging.json` or
    /// `/etc/ax-messaging.json`). Its host configuration must exist.
    Managed(PathBuf),
}

/// Resolve the context directory for the command's account. `explicit` mirrors
/// `AX_MESSAGING_DISCOVERY`; `managed` is the deployed record endpoint
/// resolution would prefer after it.
pub fn resolve_cli_location(
    home: &Path,
    profile: Option<&str>,
) -> aster_diagnostics::Result<ContextLocation> {
    #[cfg(unix)]
    {
        resolve_location(home, profile, discovery_source())
            .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))
    }
    #[cfg(not(unix))]
    {
        // endpoint() honors AX_MESSAGING_DISCOVERY on Windows too, but the
        // record does not identify a state directory this command could map to
        // the host's contexts file. Refuse rather than write where the
        // addressed daemon never reads.
        resolve_cli_location_for(home, profile, std::env::var_os("AX_MESSAGING_DISCOVERY"))
    }
}

#[cfg(not(unix))]
fn resolve_cli_location_for(
    home: &Path,
    profile: Option<&str>,
    explicit: Option<std::ffi::OsString>,
) -> aster_diagnostics::Result<ContextLocation> {
    if explicit.is_some() {
        return Err(usage_error(
            "AX_MESSAGING_DISCOVERY selects an endpoint whose discovery contexts file this command cannot locate on Windows; unset it to manage the local host layout, or manage contexts on the addressed host",
        ));
    }
    resolve_location(home, profile, discovery_source())
        .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))
}

/// Find the daemon or profile location that supplies local harness discovery.
#[cfg(unix)]
pub fn discovery_source() -> Option<DiscoverySource> {
    if let Some(explicit) = std::env::var_os("AX_MESSAGING_DISCOVERY") {
        return Some(DiscoverySource::Explicit(PathBuf::from(explicit)));
    }
    let user = crate::messaging::harness::home_directory()
        .map(|home| home.join(".config/ax/messaging.json"));
    if let Some(user) = user
        && user.exists()
    {
        return Some(DiscoverySource::Managed(user));
    }
    let system = PathBuf::from("/etc/ax-messaging.json");
    system.exists().then_some(DiscoverySource::Managed(system))
}

/// Use the profile home layout when the host has no separate discovery source.
#[cfg(not(unix))]
pub fn discovery_source() -> Option<DiscoverySource> {
    // Windows managed hosts keep their state under the same home layout the
    // CLI uses, so only an explicit record could differ and it has no
    // separate state directory to resolve.
    None
}

/// Resolve one location from the discovery source. Managed hosts read
/// `<server.json state_directory>/messaging`; the owner broker reads
/// `<home>/messaging/<validated profile>`.
pub fn resolve_location(
    home: &Path,
    profile: Option<&str>,
    source: Option<DiscoverySource>,
) -> Result<ContextLocation> {
    match source {
        Some(DiscoverySource::Explicit(discovery)) => {
            // endpoint() still talks to this record's daemon, so writing to the
            // owner layout here would configure nothing. The record must sit
            // beside its host configuration, exactly as for a managed record.
            let state = managed_state_directory(&discovery)?.ok_or_else(|| {
                anyhow!(
                    "the deployed host configuration for the messaging service selected by {} is missing, so its discovery contexts file cannot be located; unset AX_MESSAGING_DISCOVERY or point it beside the host configuration",
                    diagnostic_path(&discovery)
                )
            })?;
            Ok(ContextLocation {
                directory: state.join("messaging"),
                managed: true,
            })
        }
        Some(DiscoverySource::Managed(discovery)) => {
            let state = managed_state_directory(&discovery)?.ok_or_else(|| {
                anyhow!(
                    "the deployed host configuration for the messaging service at {} is missing, so its discovery contexts file cannot be located",
                    diagnostic_path(&discovery)
                )
            })?;
            Ok(ContextLocation {
                directory: state.join("messaging"),
                managed: true,
            })
        }
        None => owner_location(home, profile),
    }
}

fn owner_location(home: &Path, profile: Option<&str>) -> Result<ContextLocation> {
    let config = aster_config::load(home).map_err(|error| anyhow!("{error}"))?;
    let profile = config.selected_profile_name(profile);
    aster_config::validate_profile_name(&profile).map_err(|error| anyhow!("{error}"))?;
    Ok(ContextLocation {
        directory: home.join("messaging").join(profile),
        managed: false,
    })
}

/// The `state_directory` recorded by the deployed host configuration that
/// belongs to one discovery record. The host composes its messaging state at
/// `<state_directory>/messaging` (host/unix.rs), which is exactly where this
/// resolves.
fn managed_state_directory(discovery: &Path) -> Result<Option<PathBuf>> {
    let Some(directory) = discovery.parent() else {
        return Ok(None);
    };
    let candidates = [
        directory.join("server.json"),
        directory.join("ax").join("server.json"),
    ];
    let Some(config_path) = candidates.iter().find(|candidate| candidate.exists()) else {
        return Ok(None);
    };
    let bytes = crate::files::read_bounded(config_path, 65_536, false).map_err(|error| {
        anyhow!(
            "deployed host configuration {}: {error}",
            diagnostic_path(config_path)
        )
    })?;
    let config: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow!(
            "deployed host configuration {} is invalid: {error}",
            diagnostic_path(config_path)
        )
    })?;
    let state = config
        .get("state_directory")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            anyhow!(
                "deployed host configuration {} records no state directory",
                diagnostic_path(config_path)
            )
        })?;
    let state = PathBuf::from(state);
    ensure!(
        state.is_absolute() && state.as_os_str().len() <= 4096,
        "deployed host configuration {} records an invalid state directory",
        diagnostic_path(config_path)
    );
    Ok(Some(state))
}

/// A managed deployment's state belongs to the service account. Refuse rather
/// than write a file the daemon would not trust, and never loosen ownership or
/// mode to make the write succeed.
pub fn ensure_managed_writable(location: &ContextLocation) -> Result<()> {
    if !location.managed {
        return Ok(());
    }
    let mut existing = location.directory.as_path();
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = existing.parent() else {
                    return Err(anyhow!(
                        "the deployed messaging state directory {} is unavailable",
                        diagnostic_path(&location.directory)
                    ));
                };
                existing = parent;
            }
            Err(error) => {
                return Err(anyhow!(
                    "the deployed messaging state directory {}: {error}",
                    diagnostic_path(&location.directory)
                ));
            }
        }
    }
    let metadata = std::fs::symlink_metadata(existing).map_err(|error| {
        anyhow!(
            "the deployed messaging state directory {}: {error}",
            diagnostic_path(&location.directory)
        )
    })?;
    let _ = &metadata;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.is_dir() && metadata.uid() == crate::platform::euid(),
            "the deployed messaging state at {} belongs to the messaging service account, not this account; run this command as that account or manage discovery contexts on the host",
            diagnostic_path(existing)
        );
        ensure!(
            metadata.mode() & 0o200 != 0,
            "the deployed messaging state at {} is not writable by this account; run this command as the messaging service account",
            diagnostic_path(existing)
        );
    }
    #[cfg(windows)]
    {
        crate::platform::windows::verify_private_directory(existing).map_err(|error| {
            anyhow!(
                "the deployed messaging state at {} is not writable by this account: {error}",
                diagnostic_path(existing)
            )
        })?;
    }
    Ok(())
}

/// One serialized read-modify-write at a time. The lock file lives beside the
/// contexts file and uses the same private-state policy.
pub fn manage_lock(directory: &Path) -> Result<std::fs::File> {
    use fs2::FileExt;
    crate::platform::private::private_dir(directory).map_err(|error| {
        anyhow!(
            "discovery contexts directory {}: {error}",
            diagnostic_path(directory)
        )
    })?;
    let path = directory.join("discovery-contexts.lock");
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?
    };
    #[cfg(windows)]
    let file = crate::platform::windows::open_private_file(&path).map_err(|error| {
        anyhow!(
            "discovery contexts lock {}: {error}",
            diagnostic_path(&path)
        )
    })?;
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    file.try_lock_exclusive().map_err(|_| {
        anyhow!("another discovery contexts command is running; retry after it finishes")
    })?;
    Ok(file)
}

/// Render the registered context and account ownership for text output.
pub fn context_lines(context: &RegisteredContext, principal: &PlatformPrincipal) -> String {
    let mut lines = Vec::new();
    for (harness, root) in context.roots() {
        let trust = match validate_root(root, principal) {
            Ok(()) => "ready".to_owned(),
            Err(error) => format!("unavailable: {error:#}"),
        };
        lines.push(format!(
            "  {harness}: {} ({trust})",
            crate::messaging::harness::visible(&root.display().to_string())
        ));
    }
    lines.join("\n")
}

/// Encode the registered context and account ownership for structured output.
pub fn context_value(
    context: &RegisteredContext,
    principal: &PlatformPrincipal,
) -> serde_json::Value {
    let mut value = serde_json::json!({"name": context.label});
    if let Some(root) = &context.claude_config_dir {
        value["claude_config_dir"] = serde_json::json!(root);
    }
    if let Some(root) = &context.codex_home {
        value["codex_home"] = serde_json::json!(root);
    }
    let errors: Vec<String> = context
        .roots()
        .into_iter()
        .filter_map(|(harness, root)| {
            validate_root(root, principal)
                .err()
                .map(|error| format!("{harness} root: {error:#}"))
        })
        .collect();
    value["available"] = serde_json::json!(errors.is_empty());
    if !errors.is_empty() {
        value["error"] = serde_json::json!(errors.join("; "));
    }
    value
}
