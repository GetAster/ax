//! Public identity bytes shared by messaging, registration and v1 records.
//!
//! This type never contains a signing seed. It lives in a neutral module so
//! the v1 wire contract, registration proofs and provisioned configuration can
//! all use one public-key representation.

use serde::{Deserialize, Serialize};

/// Public key bytes only; this type never contains a signing seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Wrap the 32 bytes of a public key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Return the public key’s exact bytes.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
    /// Render the key as lowercase hexadecimal.
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
    /// Decode a 32-byte hexadecimal public key.
    pub fn from_hex(value: &str) -> anyhow::Result<Self> {
        Ok(Self(hex::decode(value)?.try_into().map_err(|_| {
            anyhow::anyhow!("public key must be 32 bytes")
        })?))
    }
}
impl std::fmt::Display for PublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}
