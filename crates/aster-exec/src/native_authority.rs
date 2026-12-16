//! The library's live enrollment authority as Exec uses it, through the Aster
//! SDK. This adapter never verifies signatures or derives admission from
//! caller-supplied JSON: every decision is the library's.

use ax_runtime::sdk::{
    self, AsterServer, Node,
    delegation::{LinkKind, VerifyRequest},
    enrollment::{AdmissionEvidence, Enrollment},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
/// Outcome of a failed native enrollment or admission check.
pub enum AdmissionError {
    /// No enrollment session for this peer could be established.
    NotAdmitted,
    /// The native authority explicitly refused this peer.
    Denied(String),
    /// The authority could not evaluate admission.
    Unavailable(String),
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAdmitted => formatter.write_str("peer has no enrollment session"),
            Self::Denied(reason) | Self::Unavailable(reason) => formatter.write_str(reason),
        }
    }
}
impl std::error::Error for AdmissionError {}

/// The library's decision, as Exec acts on it. Only a definite denial is
/// [`AdmissionError::Denied`]. A clock outside the activation leeway is not
/// definite: the C ABI reported it as `UNAVAILABLE` (with the clock-skew
/// enrollment flag), which ax read as [`AdmissionError::Unavailable`], so it
/// stays that. `check_local_principal` reports it as `Unavailable` itself.
/// A denial's typed reason (C ABI 9.37) is not kept: Exec acts on the kind
/// of decision only, and the message still names the reason.
impl From<sdk::enrollment::AdmissionError> for AdmissionError {
    fn from(error: sdk::enrollment::AdmissionError) -> Self {
        use sdk::enrollment::AdmissionError as Sdk;
        match error {
            Sdk::NotAdmitted => Self::NotAdmitted,
            Sdk::Denied { message, .. } => Self::Denied(message),
            skew @ Sdk::ClockSkew(_) => Self::Unavailable(skew.to_string()),
            unavailable @ Sdk::Unavailable(_) => Self::Unavailable(unavailable.to_string()),
        }
    }
}

#[derive(Clone, Debug)]
/// Claims obtained from a verified enrollment session.
pub struct AdmissionClaims {
    /// Scope restriction from the credential, when one is present.
    pub scopes: Option<BTreeSet<String>>,
}

/// Only constructed from the enrollment engine's verified session evidence.
#[derive(Clone, Debug)]
pub struct VerifiedAdmissionEvidence {
    subject: [u8; 32],
    root: [u8; 32],
    audience: Vec<String>,
    claims: AdmissionClaims,
    issued_at: u64,
    not_before: Option<u64>,
    expires_at: Option<u64>,
}

fn key(value: &str) -> Option<[u8; 32]> {
    hex::decode(value).ok()?.try_into().ok()
}

impl VerifiedAdmissionEvidence {
    pub(crate) fn from_sdk(evidence: &AdmissionEvidence) -> Self {
        Self {
            subject: evidence.subject,
            root: evidence.root,
            audience: evidence.audience.clone(),
            claims: AdmissionClaims {
                scopes: evidence.scopes.clone(),
            },
            issued_at: evidence.issued_at,
            not_before: evidence.not_before,
            expires_at: evidence.expires_at,
        }
    }
    /// Public key of the peer admitted by this evidence.
    pub fn subject(&self) -> &[u8; 32] {
        &self.subject
    }
    /// The trusted root, matching the source SDK's `evidence.issuer()`.
    pub fn issuer(&self) -> &[u8; 32] {
        &self.root
    }
    /// Audiences for which the credential was accepted.
    pub fn audience(&self) -> &[String] {
        &self.audience
    }
    /// Claims obtained from the verified admission evidence.
    pub fn claims(&self) -> &AdmissionClaims {
        &self.claims
    }
    /// Credential issue time in seconds since the Unix epoch.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    /// Earliest valid time, in Unix seconds, when the credential specifies one.
    pub fn not_before(&self) -> Option<u64> {
        self.not_before
    }
    /// Expiry time in Unix seconds, when the credential specifies one.
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

#[derive(Clone, Debug, Deserialize)]
/// Effective operation, resource and request restrictions from an action chain.
pub struct ActionClaims {
    /// Operations authorized by the complete chain.
    pub operations: BTreeSet<String>,
    /// Resource names authorized by the complete chain.
    pub resources: Vec<String>,
    /// Digest binding the chain to a particular request, when present.
    pub request: Option<String>,
}

#[derive(Clone, Debug)]
/// Action authority verified by the native enrollment engine.
pub struct VerifiedAction {
    /// Restrictions the Exec service must enforce on use of the action.
    pub claims: ActionClaims,
    digest: [u8; 32],
    issuers: Vec<[u8; 32]>,
    jtis: Vec<String>,
}

impl VerifiedAction {
    /// Digest of the verified action chain.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    /// Public keys of the issuers identified by the engine.
    pub fn issuers(&self) -> &[[u8; 32]] {
        &self.issuers
    }
    /// Token identifiers returned for revocation and reuse checks.
    pub fn jtis(&self) -> &[String] {
        &self.jtis
    }
}

/// A handle to a running server's live enrollment and revocation state.
#[derive(Clone)]
pub struct NativeAdmission {
    node: Node,
    enrollment: Enrollment,
}

impl NativeAdmission {
    /// Use the enrollment of this server, or `None` when it runs without
    /// enrollment.
    pub fn new(server: &AsterServer) -> Option<Self> {
        Some(Self {
            node: server.node().clone(),
            enrollment: server.enrollment()?.clone(),
        })
    }
    /// The server's node, for its enrollment's node-level operations.
    pub fn node(&self) -> &Node {
        &self.node
    }
    /// The server's enrollment, for live peer checks and revocations.
    pub fn enrollment(&self) -> &Enrollment {
        &self.enrollment
    }

    pub(crate) async fn check(&self, caller: &[u8; 32]) -> Result<(), AdmissionError> {
        self.enrollment
            .check_peer(caller)
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    pub(crate) async fn verify_action(
        &self,
        actor: &str,
        chain: &str,
        principal: &str,
        audience: &str,
    ) -> Result<VerifiedAction, String> {
        let subject = key(actor).ok_or("actor is not a node identity")?;
        let anchor = key(principal).ok_or("principal is not a node identity")?;
        let verified = self
            .node
            .verify_delegation(&VerifyRequest {
                chain: chain.to_owned(),
                kind: LinkKind::Action,
                subject,
                anchors: vec![anchor],
                audience: audience.to_owned(),
                now: crate::unix_millis() / 1000,
                supported_restrictions: Vec::new(),
            })
            .map_err(|error| error.to_string())?;
        if verified.kind != LinkKind::Action {
            return Err("native authority did not verify an action chain".into());
        }
        Ok(VerifiedAction {
            claims: serde_json::from_value(verified.claims).map_err(|error| error.to_string())?,
            digest: key(&verified.digest).ok_or("invalid native chain digest")?,
            issuers: verified
                .issuers
                .iter()
                .map(|issuer| key(issuer).ok_or("invalid native issuer"))
                .collect::<Result<_, _>>()?,
            jtis: verified.jtis,
        })
    }

    pub(crate) fn evidence(&self, caller: &[u8; 32]) -> Option<VerifiedAdmissionEvidence> {
        Some(VerifiedAdmissionEvidence::from_sdk(
            &self.node.peer_claims(caller).ok()??,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// An Exec audit event ready for the configured sink.
pub struct AuditEvent {
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Event-kind identifier understood by the audit consumer.
    pub kind: String,
    /// Event-specific structured data.
    pub payload: serde_json::Value,
}
