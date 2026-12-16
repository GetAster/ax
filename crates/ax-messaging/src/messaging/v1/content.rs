//! Typed content envelope and the pinned v1 content profiles.
//!
//! The original payload bytes are authoritative and are preserved exactly.
//! They travel as canonical STANDARD base64 so arbitrary bytes, including
//! invalid UTF-8, survive a JSON round trip. This layer deliberately does not
//! parse or normalize the declared profile: profile validators for
//! `a2a.message` and `openai.responses-input` are a separate adapter slice.
//! Parsing here only rejects an unknown profile pair and an over-limit payload.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, Serializer};

use super::MAX_PAYLOAD_BYTES;

/// The four content profiles every v1 peer must support. Each entry is
/// `(format ID, schema revision)`.
pub(crate) const PINNED_PROFILES: &[(&str, &str)] = &[
    ("text", "1"),
    ("json", "1"),
    ("a2a.message", "1.0.1"),
    ("openai.responses-input", "1"),
];

/// Format and version used to interpret a message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentProfile {
    /// Payload format identifier.
    pub format: String,
    /// Revision of that format.
    pub revision: String,
}

impl ContentProfile {
    pub(crate) fn new(format: impl Into<String>, revision: impl Into<String>) -> Self {
        Self {
            format: format.into(),
            revision: revision.into(),
        }
    }

    pub(crate) fn is_pinned(&self) -> bool {
        PINNED_PROFILES
            .iter()
            .any(|(format, revision)| self.format == *format && self.revision == *revision)
    }
}

pub(crate) fn pinned_profiles() -> Vec<ContentProfile> {
    PINNED_PROFILES
        .iter()
        .map(|(format, revision)| ContentProfile::new(*format, *revision))
        .collect()
}

/// Format ID, schema revision and the original payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ContentEnvelopeWire")]
pub struct ContentEnvelope {
    format: String,
    revision: String,
    #[serde(serialize_with = "serialize_payload")]
    payload: Vec<u8>,
}

impl ContentEnvelope {
    /// Encode raw bytes that already are the complete original payload.
    pub fn new(
        format: impl Into<String>,
        revision: impl Into<String>,
        payload: &[u8],
    ) -> Result<Self> {
        let envelope = Self {
            format: format.into(),
            revision: revision.into(),
            payload: payload.to_vec(),
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Return the payload format identifier.
    pub fn format(&self) -> &str {
        &self.format
    }

    /// Return the revision of the payload format.
    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub(crate) fn profile(&self) -> ContentProfile {
        ContentProfile::new(self.format.clone(), self.revision.clone())
    }

    /// Borrow the exact payload bytes before adapter interpretation.
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.profile().is_pinned(),
            "unsupported content profile {}/{}",
            self.format,
            self.revision
        );
        ensure!(
            self.payload.len() <= MAX_PAYLOAD_BYTES,
            "content payload exceeds {MAX_PAYLOAD_BYTES} bytes"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentEnvelopeWire {
    format: String,
    revision: String,
    payload: String,
}

impl TryFrom<ContentEnvelopeWire> for ContentEnvelope {
    type Error = anyhow::Error;

    fn try_from(wire: ContentEnvelopeWire) -> Result<Self> {
        let payload = STANDARD
            .decode(&wire.payload)
            .context("content payload must be canonical base64")?;
        // Reject alternate encodings of the same bytes; every payload has one
        // wire representation.
        ensure!(
            STANDARD.encode(&payload) == wire.payload,
            "content payload must be canonical base64"
        );
        let envelope = Self {
            format: wire.format,
            revision: wire.revision,
            payload,
        };
        envelope.validate()?;
        Ok(envelope)
    }
}

fn serialize_payload<S: Serializer>(payload: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(payload))
}
