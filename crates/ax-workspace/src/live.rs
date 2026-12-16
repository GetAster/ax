//! Authenticated live-transfer handoff. Decoding never grants filesystem access.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Identity, request contents and destination policy offered by a live source.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveReference {
    /// Native key for the authorized transfer scope.
    pub scope_key: [u8; 32],
    /// Transfer UUID as its 16-byte representation.
    pub operation: [u8; 16],
    /// Digest of the exact transfer request.
    pub request_digest: [u8; 32],
    /// Node identity authorized to receive the workspace.
    pub receiver: [u8; 32],
    /// Node identity that published the workspace.
    pub source: [u8; 32],
    /// Authenticated requester, which must be the source for this flow.
    pub caller: [u8; 32],
    /// Filesystem device and inode of the published root.
    pub source_root: (u64, u64),
    /// Filesystem device and inode of the prepared receiving root.
    pub destination_root: (u64, u64),
    /// Native session identifier for the live publication.
    pub source_session: [u8; 16],
    /// Native strict-application mode, which this host flow refuses.
    pub strict: bool,
    /// Whether the receiver must require durable materialization.
    pub durable: bool,
    /// Whether the receiver must audit the result before readiness.
    pub audit: bool,
    /// Relative paths excluded from replacement or deletion.
    pub protected: BTreeSet<String>,
    /// Relative paths eligible for deletion under the supplied request.
    pub deletions: BTreeSet<String>,
}
impl LiveReference {
    /// Serialize this exact reference in the format the native receiver takes.
    pub fn native_reference(&self) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self)?;
        value["kind"] = serde_json::json!("live");
        Ok(value)
    }

    /// Check the offered operation, peer identities, destination and policy
    /// against the host's independently authorized values.
    pub fn authorize(
        &self,
        id: uuid::Uuid,
        source: &str,
        receiver: &str,
        root: (u64, u64),
        durable: bool,
    ) -> Result<()> {
        if self.operation != *id.as_bytes()
            || self.source != node_bytes(source)?
            || self.caller != self.source
            || self.receiver != node_bytes(receiver)?
            || self.destination_root != root
        {
            return Err(Error::LiveIdentityMismatch);
        }
        if self.durable != durable || self.audit != durable || self.strict {
            return Err(Error::LivePolicyMismatch);
        }
        Ok(())
    }
}
/// Decode a node identity from exactly 64 hexadecimal digits.
pub fn node_bytes(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidNodeIdentity);
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::InvalidNodeIdentity)?;
    }
    Ok(bytes)
}

#[cfg(unix)]
/// An open directory whose filesystem identity can be checked before use.
pub struct DestinationRoot {
    /// Canonical spelling captured at preparation.
    pub path: PathBuf,
    /// Device and inode shared by the saved path and open directory handle.
    pub identity: (u64, u64),
    file: File,
}
#[cfg(unix)]
impl DestinationRoot {
    /// Resolve the path and open its final directory without following a replacement symlink.
    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // Resolve the spelling first so the held-descriptor checks below bind
        // to the directory's true identity. Callers may pass symlinked forms
        // such as `/tmp` (a symlink to `/private/tmp` on macOS); the binding
        // and later validation use the resolved path, so the security model
        // is unchanged.
        let path = path.canonicalize()?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&path)?;
        let meta = file.metadata()?;
        let root = Self {
            path,
            identity: (meta.dev(), meta.ino()),
            file,
        };
        root.validate()?;
        Ok(root)
    }
    /// Verify that the path still names the directory held open by this handle.
    pub fn validate(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let path = std::fs::symlink_metadata(&self.path)?;
        let held = self.file.metadata()?;
        if !path.is_dir()
            || path.file_type().is_symlink()
            || (path.dev(), path.ino()) != self.identity
            || (held.dev(), held.ino()) != self.identity
        {
            return Err(Error::DestinationChanged);
        }
        Ok(())
    }
}

#[cfg(unix)]
/// Live transfer readiness and the destination identity retained for launch.
pub struct LiveReady {
    /// Verified native ownership and receipt.
    pub outcome: crate::ReadyWorkspace,
    /// Exact authorized source reference used for the receive.
    pub reference: LiveReference,
    /// Verified destination path.
    pub destination: String,
    /// Node identity of the receiver.
    pub receiver: String,
    /// Durable journal that owns this transfer's lease.
    pub journal: crate::ExecutionJournal,
    /// Open destination root to revalidate at job launch.
    pub root: Arc<DestinationRoot>,
}
