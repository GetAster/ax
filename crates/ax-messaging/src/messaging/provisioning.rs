//! Public provisioning records shared by setup, deployment and the local service.
use super::{
    keys::PublicKey,
    registration::{
        GrantPermission, RecordStatus, RegistrationGrant, Signed, check_revision, verify_grant,
    },
};
use aster_diagnostics::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::platform::principal::PlatformPrincipal;

/// Registration grant with the owner’s signature over its exact payload.
pub type SignedGrant = Signed<RegistrationGrant>;

/// The registration socket is separate from the privileged Exec helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MessagingConfig {
    /// Private state file containing the local registration grant.
    pub grant_file: PathBuf,
    /// Deprecated provisioning path retained so existing deploy configs still
    /// deserialize. The v1 runtime never opens it; the v1 store lives under
    /// the host state directory with its own format marker.
    pub inbox: PathBuf,
    /// Configured local endpoint path.
    pub registration_socket: PathBuf,
    /// Operating-system account the local endpoint admits. Unix records a
    /// uid/gid; Windows records a SID. Never a numeric UID on Windows.
    pub registration_principal: PlatformPrincipal,
    /// Discovery record read by local clients to locate the endpoint.
    pub discovery_file: PathBuf,
}

/// Guidance shown wherever a pre-v1 messaging section is refused. The v1
/// explicit reset is carried by `ax messaging reset`, never silently.
pub const LEGACY_MESSAGING_CONFIG: &str = "this node's messaging \
configuration was written by a pre-v1 ax release (the experimental \
messaging line). Version 1 is an explicit reset: run `ax messaging reset` \
on this node to archive the old store and re-initialize messaging in \
place; nothing is deleted";

/// The pre-v1 experimental section carried `registration_uid`; the v1 line
/// carries `registration_principal` instead. Detection stays keyed to the
/// removed field so any pre-v1 section (deploy or local) is recognized.
pub fn is_legacy_messaging_section(value: &serde_json::Value) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.contains_key("registration_uid"))
}

/// Mirror of [`MessagingConfig`] that serde can derive directly. A manual
/// `Deserialize` for the public struct cannot use
/// `serde_json::from_value::<MessagingConfig>` (it would recurse into
/// itself), so the parse round-trips through this private shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessagingConfigShape {
    grant_file: PathBuf,
    inbox: PathBuf,
    registration_socket: PathBuf,
    registration_principal: PlatformPrincipal,
    discovery_file: PathBuf,
}

impl<'de> Deserialize<'de> for MessagingConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        match serde_json::from_value::<MessagingConfigShape>(value.clone()) {
            Ok(shape) => Ok(MessagingConfig {
                grant_file: shape.grant_file,
                inbox: shape.inbox,
                registration_socket: shape.registration_socket,
                registration_principal: shape.registration_principal,
                discovery_file: shape.discovery_file,
            }),
            Err(error) => {
                if is_legacy_messaging_section(&value) {
                    Err(D::Error::custom(LEGACY_MESSAGING_CONFIG))
                } else {
                    Err(D::Error::custom(error.to_string()))
                }
            }
        }
    }
}

/// Current discovery record shape.
///
/// Version 2 added the Windows pipe secret. A version 1 record still describes
/// a valid Unix socket, but on Windows it can only name the guessable
/// pre-secret pipe, so Windows refuses it rather than keeping a squattable
/// endpoint.
pub const DISCOVERY_VERSION: u32 = 2;

/// Contains only public routing and trust information, never server credentials.
///
/// The one exception is the Windows `pipe_secret`: that record is private state
/// (the DACL-scoped file `ax admin setup` writes), the value authorizes nothing
/// on its own, and Unix records omit it entirely.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// Version of the discovery record.
    pub version: u32,
    /// Owner root key.
    pub root: PublicKey,
    /// Key of the daemon serving the endpoint.
    pub node: PublicKey,
    /// Configured endpoint path before platform-specific name derivation.
    pub registration_socket: PathBuf,
    /// Public description of the account that may use the local endpoint.
    pub registration_principal: PlatformPrincipal,
    /// Random per-install value mixed into the Windows named-pipe name, so
    /// another account cannot pre-create (squat) the endpoint. The record is
    /// private state on Windows; Unix records leave it empty because their
    /// socket is authenticated by file ownership.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pipe_secret: String,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery")
            .field("version", &self.version)
            .field("root", &self.root)
            .field("node", &self.node)
            .field("registration_socket", &self.registration_socket)
            .field("registration_principal", &self.registration_principal)
            .finish_non_exhaustive()
    }
}

impl Discovery {
    /// Reject a record version this binary cannot interpret.
    ///
    /// Version 0 is not a version, and a newer record may carry fields or
    /// semantics this code would silently ignore. Every reader applies the
    /// same rule before using a record; platform-specific requirements (the
    /// Windows pipe secret) are checked by the reader that has them.
    pub fn ensure_supported_version(&self) -> Result<()> {
        if self.version == 0 || self.version > DISCOVERY_VERSION {
            return Err(Error::usage(format!(
                "unsupported messaging discovery version {}; this record was written by another version of ax (expected {DISCOVERY_VERSION})",
                self.version
            )));
        }
        Ok(())
    }

    /// A fresh per-install pipe secret: two UUIDv4 values (244 random bits)
    /// as 64 hex characters. The name only has to be unguessable before the
    /// endpoint exists.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn new_pipe_secret() -> String {
        format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        )
    }

    /// The Windows secret to keep when a record is rewritten at `path`: an
    /// existing complete record's value is reused so re-running setup or
    /// redeploying never renames a live endpoint. A missing, unreadable or
    /// pre-secret record yields a fresh value.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn retained_pipe_secret(path: &std::path::Path) -> String {
        let Ok(bytes) = crate::files::read_bounded(path, 65536, cfg!(windows)) else {
            return Self::new_pipe_secret();
        };
        let Ok(record) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::new_pipe_secret();
        };
        if record.version == DISCOVERY_VERSION && !record.pipe_secret.is_empty() {
            record.pipe_secret
        } else {
            Self::new_pipe_secret()
        }
    }

    /// Decode the Windows pipe secret. A record written before the field
    /// existed has no unguessable name to derive, so it fails closed instead
    /// of silently addressing the squattable legacy pipe.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn pipe_secret_bytes(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(&self.pipe_secret)
            .map_err(|_| Error::usage("invalid messaging pipe secret"))?;
        bytes
            .try_into()
            .map_err(|_| Error::usage("invalid messaging pipe secret"))
    }
}

/// Issue the owner’s local agent-registration grant for the named node.
pub fn issue(root: &[u8; 32], node: [u8; 32]) -> Result<SignedGrant> {
    let key = ed25519_dalek::SigningKey::from_bytes(root);
    Ok(Signed::sign(
        &RegistrationGrant {
            version: 1,
            root: PublicKey(key.verifying_key().to_bytes()),
            grant_id: uuid::Uuid::new_v4().to_string(),
            node: PublicKey(node),
            permission: GrantPermission::RegisterLocalAgents,
            revision: 1,
            status: RecordStatus::Active,
        },
        &key,
    )?)
}

/// Verify the retained registration grant before a host enables local agent
/// registration. This reads only the provisioning grant file; the deprecated
/// experimental inbox path is never opened.
pub fn verify_local_grant(
    path: &std::path::Path,
    root: PublicKey,
    node: PublicKey,
) -> Result<SignedGrant> {
    let grant: SignedGrant =
        serde_json::from_slice(&crate::files::read_bounded(path, 65536, false)?)?;
    verify_grant(&grant, root, node)?;
    Ok(grant)
}

/// Authenticate retained state before comparing revisions; never replace revocation.
pub fn validate(
    grant: &SignedGrant,
    root: [u8; 32],
    node: [u8; 32],
    previous: Option<&SignedGrant>,
) -> Result<()> {
    let incoming = verify_grant(grant, PublicKey(root), PublicKey(node))?;
    if let Some(previous) = previous {
        let previous = verify_grant(previous, PublicKey(root), PublicKey(node))?;
        check_revision(Some(&previous.observation()), &incoming.observation())?;
        if previous.payload().status != RecordStatus::Active {
            return Err(Error::new(
                ErrorKind::Denied,
                "recorded registration authority is revoked",
            ));
        }
    }
    if incoming.payload().status != RecordStatus::Active {
        return Err(Error::new(
            ErrorKind::Denied,
            "registration authority is revoked",
        ));
    }
    Ok(())
}

/// Called while the profile identity lock is held. The separate observation detects
/// loss or rollback of authority without issuing a replacement grant.
pub fn load_or_issue(
    path: &std::path::Path,
    pin: &std::path::Path,
    root: &[u8; 32],
    node: [u8; 32],
) -> Result<SignedGrant> {
    fn read(path: &std::path::Path) -> Result<Option<SignedGrant>> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(Some(serde_json::from_slice(&crate::files::read_bounded(
                path, 65536, true,
            )?)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    let previous = read(pin)?;
    let grant = match read(path)? {
        Some(grant) => grant,
        None if previous.is_some() => {
            return Err(Error::new(
                ErrorKind::Denied,
                "recorded registration authority is missing",
            ));
        }
        None => {
            let grant = issue(root, node)?;
            aster_keystore::write_secret_file(path, &serde_json::to_string(&grant)?)?;
            grant
        }
    };
    validate(
        &grant,
        ed25519_dalek::SigningKey::from_bytes(root)
            .verifying_key()
            .to_bytes(),
        node,
        previous.as_ref(),
    )?;
    crate::platform::private::save_private(pin, &serde_json::to_vec(&grant)?)?;
    Ok(grant)
}
