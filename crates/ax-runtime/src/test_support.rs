//! Composable public-runtime fixtures. Tests own their nodes, dispatch servers,
//! documents and synchronization explicitly; these helpers add no policy.

use anyhow::Result;
use serde_json::Value;
use std::path::PathBuf;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn public(seed: [u8; 32]) -> Result<[u8; 32]> {
    Ok(crate::sdk::SecretKey::from_bytes(seed)
        .public_key()
        .to_bytes())
}

/// A loopback node configuration with the identity `seed`: no relay, an
/// ephemeral local port, and calls answered on connections it dials.
pub fn loopback(seed: [u8; 32]) -> crate::sdk::AsterConfig {
    let mut config = crate::sdk::AsterConfig::builder()
        .relay(crate::sdk::RelayMode::Disabled)
        .bind_addr("127.0.0.1:0")
        .build();
    config.secret_key = Some(crate::sdk::SecretKey::from_bytes(seed));
    config.answer_calls_on_dialed_connections = true;
    config
}

/// A persistent enrollment credential for `subject`, signed by `signer`: the
/// root's one link, or a delegated issuer's leaf under `parent` (the issuer's
/// delegation chain). `claims` is the library's claims object
/// (`{"scopes","tags","attributes"}`).
pub fn issue(
    signer: [u8; 32],
    subject: [u8; 32],
    audience: &str,
    issued_at: u64,
    expires_at: u64,
    claims: Value,
    parent: Option<&str>,
) -> Result<crate::sdk::enrollment::IssuedEnrollmentCredential> {
    use crate::sdk::enrollment::{
        EnrollmentIssueRequest, Registration, issue_credential, issue_delegated_credential,
    };
    let mut request = EnrollmentIssueRequest::new(subject, audience, expires_at);
    request.claims = serde_json::from_value(claims)?;
    request.registration = Registration::Persistent;
    let signer = crate::sdk::SecretKey::from_bytes(signer);
    Ok(match parent {
        Some(delegation) => issue_delegated_credential(&signer, delegation, &request, issued_at)?,
        None => issue_credential(&signer, &request, issued_at)?,
    })
}

/// One fleet's trust, as each enrolled fixture node holds it.
pub struct FleetTrust {
    pub root: [u8; 32],
    pub namespace: [u8; 32],
    pub audience: String,
}

impl FleetTrust {
    /// `base` enrolled in this fleet with `credential`, keeping its policy
    /// state at `state_path` and never renewing.
    pub fn config(
        &self,
        mut base: crate::sdk::AsterConfig,
        credential: &str,
        state_path: PathBuf,
    ) -> crate::sdk::AsterConfig {
        base.root_pubkey = Some(crate::sdk::PublicKey::from_bytes(self.root));
        base.enrollment_credential_chain = Some(credential.to_owned());
        base.enrollment.audience = Some(self.audience.clone());
        base.enrollment.fleet_namespace = Some(hex(&self.namespace));
        base.enrollment.state_path = Some(state_path);
        base.enrollment.renew = Some(false);
        base
    }
}

/// The fleet namespace `namespace_secret` opened writable on `node`, with
/// `author_seed` imported as its default author.
pub async fn fleet_document(
    node: &crate::sdk::Node,
    author_seed: [u8; 32],
    namespace_secret: [u8; 32],
) -> Result<(crate::sdk::Doc, crate::sdk::AuthorId)> {
    let docs = node.docs();
    let author = docs
        .import_author(&crate::sdk::SecretKey::from_bytes(author_seed))
        .await?;
    docs.set_default_author(&author).await?;
    let document = docs
        .open_or_import_write_namespace(crate::sdk::NamespaceSecret::from_bytes(namespace_secret))
        .await?;
    Ok((document, author))
}
