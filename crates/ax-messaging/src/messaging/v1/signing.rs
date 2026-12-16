//! Domain-separated signing for the v1 contract.
//!
//! A signature covers one of the fixed [`Domain`] prefixes followed by the
//! exact JSON payload bytes that were signed. The closed domain set is the
//! reason a v1 payload can never authenticate under the removed experimental
//! `ax/messaging/.../v1` domains: those bytes are not constructible through
//! [`Payload`]. Deserialization never verifies anything; callers must pass the
//! expected signer key to `Signed::authenticate`.

use std::marker::PhantomData;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned, de::Error as _,
    ser::SerializeStruct,
};
use sha2::{Digest, Sha256};

use crate::messaging::keys::PublicKey;

use super::message::Message;

/// Exact signature prefixes. The trailing NUL keeps each domain unambiguous
/// against the JSON payload that follows it.
pub(crate) const MESSAGE_DOMAIN: &[u8] = b"ax/agent-messaging/message/v1\0";
pub(crate) const STATUS_DOMAIN: &[u8] = b"ax/agent-messaging/status/v1\0";
pub(crate) const CONTROL_DOMAIN: &[u8] = b"ax/agent-messaging/control/v1\0";
pub(crate) const DISPOSITION_DOMAIN: &[u8] = b"ax/agent-messaging/disposition/v1\0";
pub(crate) const DIRECTORY_DESCRIPTOR_DOMAIN: &[u8] =
    b"ax/agent-messaging/directory-descriptor/v1\0";
pub(crate) const DIRECTORY_SNAPSHOT_DOMAIN: &[u8] = b"ax/agent-messaging/directory-snapshot/v1\0";

/// Closed set of v1 signing domains. Payload types select a domain through
/// [`Payload::DOMAIN`]; no caller can supply arbitrary domain bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    /// Envelope containing a signed message.
    Message,
    /// Signed request for the recipient’s retained status.
    Status,
    /// Signed control over an existing message.
    Control,
    /// Signed processing outcome from the authenticated recipient.
    Disposition,
    /// Node-signed public mailbox descriptor.
    DirectoryDescriptor,
    /// Node-signed complete directory snapshot.
    DirectorySnapshot,
}

impl Domain {
    pub(crate) const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Message => MESSAGE_DOMAIN,
            Self::Status => STATUS_DOMAIN,
            Self::Control => CONTROL_DOMAIN,
            Self::Disposition => DISPOSITION_DOMAIN,
            Self::DirectoryDescriptor => DIRECTORY_DESCRIPTOR_DOMAIN,
            Self::DirectorySnapshot => DIRECTORY_SNAPSHOT_DOMAIN,
        }
    }

    /// Bytes covered by a signature over `payload` in this domain.
    pub(crate) fn signing_bytes(self, payload: &[u8]) -> Vec<u8> {
        let mut bytes = self.prefix().to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The status, control and disposition payloads are the remaining
/// domain-separated payloads. They select a domain only through the closed
/// [`Domain`] enum, so a payload can never pick arbitrary prefix bytes.
impl sealed::Sealed for super::payloads::StatusPayload {}
impl sealed::Sealed for super::payloads::CancelPayload {}
impl sealed::Sealed for super::payloads::DispositionPayload {}
impl sealed::Sealed for super::directory::MailboxDescriptor {}
impl sealed::Sealed for super::exchange::DirectorySnapshotPayload {}

/// A payload that may be signed by the v1 contract. Validation runs before
/// signing, so a signer never emits an over-limit or internally inconsistent
/// payload even when it was built in memory rather than parsed.
pub trait Payload: sealed::Sealed + Serialize + DeserializeOwned {
    /// Signature domain associated with this wire payload.
    const DOMAIN: Domain;
    /// Public key authorized to sign the payload.
    fn signing_key(&self) -> PublicKey;
    /// Validate the fields and size bounds of the signed payload.
    fn validate(&self) -> Result<()>;
}

impl sealed::Sealed for Message {}

impl Payload for Message {
    const DOMAIN: Domain = Domain::Message;

    fn signing_key(&self) -> PublicKey {
        self.author.key()
    }

    fn validate(&self) -> Result<()> {
        Message::validate(self)
    }
}

/// A mailbox descriptor is signed by the
/// owning node key that its payload names.
impl Payload for super::directory::MailboxDescriptor {
    const DOMAIN: Domain = Domain::DirectoryDescriptor;

    fn signing_key(&self) -> PublicKey {
        self.node
    }

    fn validate(&self) -> Result<()> {
        super::directory::MailboxDescriptor::validate(self)
    }
}

/// A complete directory snapshot is signed by
/// the owning node key its payload names. The descriptor domain cannot
/// authenticate it and vice versa.
impl Payload for super::exchange::DirectorySnapshotPayload {
    const DOMAIN: Domain = Domain::DirectorySnapshot;

    fn signing_key(&self) -> PublicKey {
        self.node
    }

    fn validate(&self) -> Result<()> {
        super::exchange::DirectorySnapshotPayload::validate(self)
    }
}

/// Maximum exact payload bytes a signed wire value may carry. The largest
/// legitimate payload is a v1 message whose 1 MiB content envelope is base64
/// inside the message JSON (~1.33 MiB); 2 MiB leaves headroom for metadata
/// without accepting an unbounded frame allocation.
pub(crate) const MAX_SIGNED_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Original payload and signature bytes, including after a
/// serialize/deserialize round trip. Both fields are canonical STANDARD
/// base64 strings on the wire so a 1 MiB payload occupies about 1.33 MiB, not
/// the roughly 4 MiB JSON number array `Vec<u8>` would produce. Parsing this
/// type is not verification.
#[derive(Debug, Clone)]
pub struct Signed<T> {
    payload: Vec<u8>,
    signature: Vec<u8>,
    kind: PhantomData<T>,
}

impl<T> PartialEq for Signed<T> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload && self.signature == other.signature
    }
}

impl<T> Eq for Signed<T> {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedWire {
    payload: String,
    signature: String,
}

impl<T> Serialize for Signed<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Signed", 2)?;
        state.serialize_field("payload", &STANDARD.encode(&self.payload))?;
        state.serialize_field("signature", &STANDARD.encode(&self.signature))?;
        state.end()
    }
}

impl<'de, T> Deserialize<'de> for Signed<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SignedWire::deserialize(deserializer)?;
        // Reject an oversized frame before decoding allocates the payload.
        let max_encoded = MAX_SIGNED_PAYLOAD_BYTES.div_ceil(3) * 4;
        if wire.payload.len() > max_encoded {
            return Err(D::Error::custom(format!(
                "signed payload exceeds {MAX_SIGNED_PAYLOAD_BYTES} bytes"
            )));
        }
        let payload = decode_canonical::<D::Error>(&wire.payload, "signed payload")?;
        if payload.len() > MAX_SIGNED_PAYLOAD_BYTES {
            return Err(D::Error::custom(format!(
                "signed payload exceeds {MAX_SIGNED_PAYLOAD_BYTES} bytes"
            )));
        }
        let signature = decode_canonical::<D::Error>(&wire.signature, "signed signature")?;
        if signature.len() != 64 {
            return Err(D::Error::custom(
                "signed signature must be 64 bytes".to_owned(),
            ));
        }
        Ok(Self::from_parts(payload, signature))
    }
}

fn decode_canonical<E: serde::de::Error>(value: &str, label: &str) -> Result<Vec<u8>, E> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| E::custom(format!("{label} must be canonical base64")))?;
    if STANDARD.encode(&bytes) != value {
        return Err(E::custom(format!("{label} must be canonical base64")));
    }
    Ok(bytes)
}

impl<T> Signed<T> {
    /// Construct untrusted wire data. [`Self::authenticate`] checks it later.
    pub(crate) fn from_parts(payload: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            payload,
            signature,
            kind: PhantomData,
        }
    }

    /// Borrow the exact bytes authenticated by the signature.
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }
}

impl<T: Payload> Signed<T> {
    /// Serialize and sign a payload with its declared author’s key.
    pub fn sign(payload: &T, key: &SigningKey) -> Result<Self> {
        payload.validate()?;
        ensure!(
            payload.signing_key() == public_key(key),
            "wrong signing key"
        );
        let payload = serde_json::to_vec(payload)?;
        ensure!(
            payload.len() <= MAX_SIGNED_PAYLOAD_BYTES,
            "signed payload exceeds {MAX_SIGNED_PAYLOAD_BYTES} bytes"
        );
        let signature = key
            .sign(&T::DOMAIN.signing_bytes(&payload))
            .to_bytes()
            .to_vec();
        Ok(Self::from_parts(payload, signature))
    }

    /// Verify against an explicitly supplied signer, then parse and validate.
    /// The payload's claimed signer is never used as authority here.
    /// Authenticate a payload in the composed Windows peer test.
    #[cfg(all(windows, feature = "test-support"))]
    #[doc(hidden)]
    pub fn authenticate_payload_for_test(&self, key: PublicKey) -> Result<T> {
        Ok(self.authenticate(key)?.payload)
    }

    pub(crate) fn authenticate(&self, key: PublicKey) -> Result<Verified<T>> {
        let key = VerifyingKey::from_bytes(&key.0).context("invalid public key")?;
        let signature =
            Signature::from_slice(&self.signature).context("invalid signature encoding")?;
        key.verify_strict(&T::DOMAIN.signing_bytes(&self.payload), &signature)
            .context("invalid messaging signature")?;
        let payload: T = serde_json::from_slice(&self.payload).context("invalid typed payload")?;
        payload.validate()?;
        ensure!(
            payload.signing_key().0 == key.to_bytes(),
            "payload signer mismatch"
        );
        Ok(Verified {
            payload,
            digest: Sha256::digest(T::DOMAIN.signing_bytes(&self.payload)).into(),
        })
    }
}

/// Derive the public key for a message-signing key.
pub fn public_key(key: &SigningKey) -> PublicKey {
    PublicKey(key.verifying_key().to_bytes())
}

/// Authenticated typed content and a domain-separated SHA-256 digest of the
/// exact signed bytes.
#[derive(Debug, Clone)]
pub(crate) struct Verified<T> {
    payload: T,
    digest: [u8; 32],
}

impl<T> Verified<T> {
    pub(crate) fn payload(&self) -> &T {
        &self.payload
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
}
