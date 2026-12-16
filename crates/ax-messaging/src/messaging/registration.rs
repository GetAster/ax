//! Registration identity proofs shared by setup, deployment and enrollment.
//!
//! These records are deliberately separate from messaging v1: the owner root
//! grants one node permission to register local agents, and that node signs a
//! registration for each local agent key. The v1 message contract never
//! repeats these proofs; transport admission and the local store bind message
//! authors instead. Rotated grants stay observable so a revoked registration
//! cannot be revived by replaying an old record.

use std::marker::PhantomData;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::keys::PublicKey;

mod sealed {
    pub trait Sealed {}
}

/// Whether this revision of a registration grant confers authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    /// This revision permits the recorded operation.
    Active,
    /// This revision withdraws the recorded authority.
    Revoked,
}

/// This grant cannot delegate, authorize Exec, or register on another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantPermission {
    /// Permit the node to register locally authorized agents.
    RegisterLocalAgents,
}

/// Owner-signed authority for one node’s local agent registrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationGrant {
    /// Version of the registration grant record.
    pub version: u32,
    /// Public key of the owner authorized to sign the grant.
    pub root: PublicKey,
    /// Stable identifier of this grant.
    pub grant_id: String,
    /// Node to which the grant applies.
    pub node: PublicKey,
    /// Registration operation this grant confers.
    pub permission: GrantPermission,
    /// Monotonic revision of this grant.
    pub revision: u64,
    /// Whether this revision grants or revokes the operation.
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentRegistration {
    pub version: u32,
    pub root: PublicKey,
    pub grant_id: String,
    pub node: PublicKey,
    pub agent: PublicKey,
    pub name: String,
    pub revision: u64,
    pub status: RecordStatus,
}

/// Closed set of typed, domain-separated registration payloads.
pub trait Payload: sealed::Sealed + Serialize + DeserializeOwned {
    /// Domain separator binding signatures to the payload type.
    const DOMAIN: &'static [u8];
    /// Identify the key authorized to sign this payload.
    fn signing_key(&self) -> PublicKey;
    /// Check the record structure and bounds before accepting it.
    fn validate(&self) -> Result<()>;
}

/// Original payload and signature bytes, including on deserialize/serialize.
/// Deserialization is not verification. Use the verification functions below.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound = "")]
pub struct Signed<T> {
    payload: Vec<u8>,
    signature: Vec<u8>,
    #[serde(skip)]
    kind: PhantomData<T>,
}

impl<T: Payload> Signed<T> {
    pub(crate) fn sign(payload: &T, key: &SigningKey) -> Result<Self> {
        payload.validate()?;
        ensure!(
            payload.signing_key() == public_key(key),
            "wrong signing key"
        );
        let payload = serde_json::to_vec(payload)?;
        let signature = key.sign(&signing_bytes::<T>(&payload)).to_bytes().to_vec();
        Ok(Self::from_parts(payload, signature))
    }

    /// Construct untrusted wire data. Verification parses and checks it later.
    pub fn from_parts(payload: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            payload,
            signature,
            kind: PhantomData,
        }
    }

    /// Borrow the exact serialized bytes covered by the signature.
    #[cfg(feature = "test-support")]
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub(super) fn authenticate(&self, key: PublicKey) -> Result<Verified<T>> {
        let key = VerifyingKey::from_bytes(&key.0).context("invalid public key")?;
        let signature =
            Signature::from_slice(&self.signature).context("invalid signature encoding")?;
        key.verify_strict(&signing_bytes::<T>(&self.payload), &signature)
            .context("invalid registration signature")?;
        let payload: T = serde_json::from_slice(&self.payload).context("invalid typed payload")?;
        payload.validate()?;
        ensure!(
            payload.signing_key().0 == key.to_bytes(),
            "payload signer mismatch"
        );
        Ok(Verified {
            payload,
            digest: Sha256::digest(signing_bytes::<T>(&self.payload)).into(),
        })
    }
}

pub(crate) fn public_key(key: &SigningKey) -> PublicKey {
    PublicKey(key.verifying_key().to_bytes())
}

fn signing_bytes<T: Payload>(payload: &[u8]) -> Vec<u8> {
    let mut bytes = T::DOMAIN.to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// Authenticated typed content and domain-separated SHA-256 payload digest.
#[derive(Debug, Clone)]
pub(crate) struct Verified<T> {
    payload: T,
    digest: [u8; 32],
}

impl<T> Verified<T> {
    pub(crate) fn payload(&self) -> &T {
        &self.payload
    }
}

fn version(version: u32) -> Result<()> {
    ensure!(version == 1, "unsupported registration payload version");
    Ok(())
}

fn uuid(value: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(value)?;
    ensure!(
        parsed.to_string() == value,
        "identifier must be a canonical UUID"
    );
    Ok(())
}

impl sealed::Sealed for RegistrationGrant {}
impl Payload for RegistrationGrant {
    const DOMAIN: &'static [u8] = b"ax/messaging/registration-grant/v1\0";
    fn signing_key(&self) -> PublicKey {
        self.root
    }
    fn validate(&self) -> Result<()> {
        version(self.version)?;
        uuid(&self.grant_id)
    }
}

impl sealed::Sealed for AgentRegistration {}
impl Payload for AgentRegistration {
    const DOMAIN: &'static [u8] = b"ax/messaging/agent-registration/v1\0";
    fn signing_key(&self) -> PublicKey {
        self.node
    }
    fn validate(&self) -> Result<()> {
        version(self.version)?;
        uuid(&self.grant_id)?;
        ensure!(!self.name.trim().is_empty(), "agent name is empty");
        Ok(())
    }
}

/// Authenticates active or revoked grants, allowing the store to observe either.
pub(crate) fn verify_grant(
    signed: &Signed<RegistrationGrant>,
    trusted_root: PublicKey,
    node: PublicKey,
) -> Result<Verified<RegistrationGrant>> {
    let verified = signed.authenticate(trusted_root)?;
    ensure!(
        verified.payload.node == node,
        "grant assigned to another node"
    );
    Ok(verified)
}

/// Store keys are root/grant ID for grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RevisionIdentity {
    Grant { root: PublicKey, grant_id: String },
}

/// Persist this atomically in the store, retaining revoked observations. Fields
/// are public for storage adapters; only construct incoming values from verified
/// records. Missing incoming proofs must never remove a previous observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevisionState {
    pub identity: RevisionIdentity,
    pub node: PublicKey,
    pub grant_id: String,
    pub revision: u64,
    pub digest: [u8; 32],
}

impl Verified<RegistrationGrant> {
    pub(crate) fn observation(&self) -> RevisionState {
        let p = &self.payload;
        RevisionState {
            identity: RevisionIdentity::Grant {
                root: p.root,
                grant_id: p.grant_id.clone(),
            },
            node: p.node,
            grant_id: p.grant_id.clone(),
            revision: p.revision,
            digest: self.digest,
        }
    }
}

/// Validate against the highest stored observation in the store's transaction.
/// Equal revision/equal digest is idempotent; other conflicts fail closed.
pub(crate) fn check_revision(
    previous: Option<&RevisionState>,
    incoming: &RevisionState,
) -> Result<()> {
    if let Some(previous) = previous {
        ensure!(
            previous.identity == incoming.identity,
            "revision identity mismatch"
        );
        ensure!(
            previous.node == incoming.node && previous.grant_id == incoming.grant_id,
            "immutable registration assignment changed"
        );
        ensure!(incoming.revision >= previous.revision, "revision rollback");
        ensure!(
            incoming.revision != previous.revision || incoming.digest == previous.digest,
            "equal revision conflict"
        );
    }
    Ok(())
}
