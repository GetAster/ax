//! Deploy-managed Windows host configuration: validation and merge rules.
//!
//! This module is platform-neutral so the merge rules are exercised on the
//! owner's machine as well as on Windows. Path validation uses Windows
//! semantics (`C:\...`, `C:/...`, `\\server\share`) instead of the host's own
//! path rules; the owner is usually macOS or Linux, where `Path::is_absolute`
//! rejects every legitimate Windows path.
//!
//! The transport facts are the Unix ones (`crate::runner_config::transport`), declared
//! here through the shared `transport_fields!` macro. The only Windows-only
//! transport key is the `peer_transport` mode value: `true` requires every
//! fact, `false` forbids any of them. `ax admin setup` writes `false`; a
//! deployment writes the facts and `true`.
//!
//! The rules mirror the Unix bootstrap's `preserve_owner_config`:
//!
//! * Identity and trust fields must match exactly. A different root, state
//!   directory, node key, messaging grant/socket/discovery or account is a
//!   different runner; it is refused, never replaced.
//! * The transport facts may be created when absent. When present, the
//!   identity and trust facts (policy namespace, audience, credential file,
//!   standalone mode) must match; routing settings (bind address, replicas,
//!   relay/discovery switches) are preserved from the existing configuration.
//! * A retained policy read ticket the deployment does not own is refused:
//!   silently carrying another operator's ticket would be a different trust
//!   decision. Removal is an explicit migration.
//! * Unknown fields and non-private files are refused, never replaced.

use crate::messaging::provisioning::MessagingConfig;
use aster_cli_kit::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use super::transport::{self, PathFlavor, TransportFacts, transport_fields};

#[cfg(windows)]
mod local;
#[cfg(windows)]
pub(crate) use local::{default_config_path, write_default_config};

transport_fields! {
    /// A Windows host configuration. The path, DACL and unknown-field policy
    /// are enforced by [`HostConfig::load`] and [`write`].
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
    pub(crate) struct HostConfig {
        /// Private host state directory. The v1 store lives below
        /// `<state_directory>/messaging-v1` and session bindings below
        /// `<state_directory>/sessions`.
        pub(crate) state_directory: PathBuf,
        /// Trusted root public key, 64 lowercase hex characters.
        pub(crate) root_public_key: String,
        /// Private file containing this node's 32-byte secret key as hex.
        pub(crate) node_key_file: PathBuf,
        /// Local messaging configuration: grant, endpoint, discovery and the
        /// authorized account principal.
        pub(crate) messaging: MessagingConfig,
        /// The transport mode. A deployment writes `true` together with the
        /// shared transport facts; a configuration created by `ax admin setup`
        /// writes `false` and keeps the fail-closed local-only behavior. The
        /// pre-16 local-only writer emitted `null`; that is the absent mode,
        /// not a partial transport, so it reads as `false`.
        #[serde(default, deserialize_with = "null_is_false")]
        pub(crate) peer_transport: bool,
    }
    optional
}

/// Read the mode value, treating a legacy `null` as the absent (`false`) mode.
/// A nested section is still a different type and does not parse.
fn null_is_false<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

/// The deployment's complete, public host configuration values. The
/// credential chain is written separately; this structure never contains it.
#[derive(Debug, Clone)]
pub(crate) struct GeneratedConfig {
    pub(crate) state_directory: PathBuf,
    pub(crate) root_public_key: String,
    pub(crate) node_key_file: PathBuf,
    pub(crate) messaging: MessagingConfig,
    pub(crate) transport: TransportFacts,
}

impl HostConfig {
    /// A local-only configuration: no peer transport, fail-closed mode.
    pub(crate) fn local_only(
        state_directory: PathBuf,
        root_public_key: String,
        node_key_file: PathBuf,
        messaging: MessagingConfig,
    ) -> Self {
        Self {
            state_directory,
            root_public_key,
            node_key_file,
            messaging,
            peer_transport: false,
            bind_address: None,
            policy_namespace: None,
            policy_replicas: None,
            audience: None,
            credential_file: None,
            policy_read_ticket_file: None,
            standalone_policy: None,
            disable_relays: None,
            disable_discovery: None,
        }
    }

    /// Read and validate the host configuration. The file is private state: a
    /// shared or replaced file is refused rather than interpreted.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let bytes = read_private(path)?;
        let config = parse(&bytes)?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        validate_config(self)
    }
}

fn parse(bytes: &[u8]) -> Result<HostConfig> {
    serde_json::from_slice(bytes).map_err(|error| {
        Error::usage(format!(
            "invalid Windows host configuration: {error}{}",
            migration_hint(bytes)
        ))
    })
}

/// A pre-16 configuration carries a nested `peer_transport` object. It does
/// not parse under the unified shape, and the error must name the reset rather
/// than leave an operator guessing.
fn migration_hint(bytes: &[u8]) -> &'static str {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(value)
            if value
                .get("peer_transport")
                .is_some_and(serde_json::Value::is_object) =>
        {
            "; a pre-16 nested peer_transport configuration requires explicit migration: run `ax undeploy ssh --purge` from the owner machine, then `ax deploy ssh`"
        }
        _ => "",
    }
}

fn read_private(path: &Path) -> Result<Vec<u8>> {
    crate::files::read_bounded(path, 65536, true).map_err(|error| {
        Error::new(
            ErrorKind::Denied,
            format!(
                "host configuration {} must be a private regular file: {error}",
                path.display()
            ),
        )
    })
}

pub(crate) fn parse_public_key(
    value: &str,
    label: &str,
) -> Result<crate::messaging::keys::PublicKey> {
    let bytes: [u8; 32] = hex::decode(value.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::usage(format!("Windows host {label} must be 64 hex characters")))?;
    Ok(crate::messaging::keys::PublicKey(bytes))
}

use crate::platform::is_windows_absolute;

fn validate_config(config: &HostConfig) -> Result<()> {
    if !is_windows_absolute(&config.state_directory) || !is_windows_absolute(&config.node_key_file)
    {
        return Err(Error::usage(
            "Windows host state directory and node key file must be absolute paths",
        ));
    }
    parse_public_key(&config.root_public_key, "root public key")?;
    if config
        .messaging
        .registration_principal
        .windows_sid()
        .is_none()
    {
        return Err(Error::usage(
            "Windows host configuration must authorize a Windows SID",
        ));
    }
    for (label, path) in [
        ("grant file", &config.messaging.grant_file),
        (
            "registration endpoint",
            &config.messaging.registration_socket,
        ),
        ("discovery file", &config.messaging.discovery_file),
    ] {
        if !is_windows_absolute(path) {
            return Err(Error::usage(format!(
                "Windows host {label} must be an absolute path"
            )));
        }
    }
    // The facts (and the all-or-none mode rule) have one validator.
    if let Some(facts) = config.transport()? {
        transport::validate(&facts, PathFlavor::Windows)?;
    }
    Ok(())
}

/// A validated merge computed without touching the file. Deployment uses this
/// to refuse a foreign identity *before* replacing any signed authority, and
/// to write the configuration only after the grant, credential and discovery
/// record exist. That ordering makes an interruption between the writes
/// retryable: a missing configuration with the signed files present is the
/// normal next attempt, never a claimed-but-unauthorized host.
pub(crate) struct PlannedConfig {
    pub(crate) bytes: Vec<u8>,
    pub(crate) changed: bool,
}

/// Compute the merged configuration without writing it.
pub(crate) fn plan(path: &Path, generated: &GeneratedConfig) -> Result<PlannedConfig> {
    let existing = match std::fs::symlink_metadata(path) {
        Ok(_) => Some(read_private(path)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let merged = merge(existing.as_deref(), generated)?;
    Ok(PlannedConfig {
        changed: existing.as_deref() != Some(merged.as_slice()),
        bytes: merged,
    })
}

/// Write a planned configuration atomically and privately. An unchanged plan
/// writes nothing.
pub(crate) fn commit(path: &Path, planned: &PlannedConfig) -> Result<()> {
    if !planned.changed {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| Error::usage("Windows host configuration path has no parent directory"))?;
    crate::platform::private::private_dir(parent)?;
    crate::platform::private::save_private(path, &planned.bytes).map_err(Into::into)
}

/// The configuration a deployment writes: the generated identity fields with
/// the generated transport facts.
fn generated_config(generated: &GeneratedConfig) -> HostConfig {
    let mut config = HostConfig::local_only(
        generated.state_directory.clone(),
        generated.root_public_key.clone(),
        generated.node_key_file.clone(),
        generated.messaging.clone(),
    );
    config.set_transport(Some(&generated.transport));
    config
}

/// Apply the merge rules and return the serialized configuration.
fn merge(existing: Option<&[u8]>, generated: &GeneratedConfig) -> Result<Vec<u8>> {
    validate_generated(generated)?;
    let Some(existing) = existing else {
        return serde_json::to_vec_pretty(&generated_config(generated)).map_err(Error::from);
    };
    let mut old = parse(existing)?;
    validate_config(&old)?;
    if old.state_directory != generated.state_directory {
        return Err(changed("state_directory"));
    }
    if old.root_public_key != generated.root_public_key {
        return Err(changed("root_public_key"));
    }
    if old.node_key_file != generated.node_key_file {
        return Err(changed("node_key_file"));
    }
    if old.messaging != generated.messaging {
        // Name the field that differs, like every other identity refusal.
        // A generic "messaging identity changed" leaves an operator guessing
        // which path or principal another deployment owns.
        let mut differing = None;
        for (field, same) in [
            (
                "messaging.grant_file",
                old.messaging.grant_file == generated.messaging.grant_file,
            ),
            (
                "messaging.inbox",
                old.messaging.inbox == generated.messaging.inbox,
            ),
            (
                "messaging.registration_socket",
                old.messaging.registration_socket == generated.messaging.registration_socket,
            ),
            (
                "messaging.registration_principal",
                old.messaging.registration_principal == generated.messaging.registration_principal,
            ),
            (
                "messaging.discovery_file",
                old.messaging.discovery_file == generated.messaging.discovery_file,
            ),
        ] {
            if !same {
                differing = Some(field);
                break;
            }
        }
        return Err(differing.map_or_else(
            || {
                Error::new(
                    ErrorKind::Denied,
                    "runner messaging identity or access changed; explicit migration is required",
                )
            },
            changed,
        ));
    }
    // Windows never wrote a policy read ticket, so no retained ticket is
    // deployment-owned: any retained ticket is a foreign trust decision.
    let existing_facts = old.transport()?;
    let facts = transport::merge(existing_facts.as_ref(), &generated.transport, &[])?;
    old.set_transport(Some(&facts));
    serde_json::to_vec_pretty(&old).map_err(Error::from)
}

fn changed(field: &str) -> Error {
    Error::new(
        ErrorKind::Denied,
        format!("runner {field} changed; explicit migration is required"),
    )
}

fn validate_generated(generated: &GeneratedConfig) -> Result<()> {
    validate_config(&generated_config(generated))
}
