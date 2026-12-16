//! Public authority value schemas. Native code owns validation and verification.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const OBSERVER_SCOPE: &str = "aster.enrollment.observer";
pub const OBSERVER_GRANT_PREFIX: &str = "aster/enrollment-grants/v1/observers";
pub const OBSERVER_GRANT_APP: &str = "aster-enrollment/observer-grant/v1";
pub const MAX_REGISTRATION_REASON_BYTES: usize = 256;

// The root policy record schemas are the SDK's (aster::authority, the
// native facade's shapes), which serialise the fields in the order ax has
// always persisted. ax keeps only the application schemas below.
pub use crate::sdk::authority::{
    BindingStatus, CredentialStatusV1, IssuerStatus, IssuerStatusV1, NamespaceBindingV1,
    NamespacePurpose, NodeRegistrationStatus, NodeRegistrationV1, credential_status_key,
    issuer_status_key, namespace_binding_key, node_registration_key, observation_key,
};
pub use crate::sdk::enrollment::{AdmissionClaims, Audience, Registration, TypedAttribute};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    Issued,
    Admitted,
}

pub fn hex_key(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub const MAX_CHAIN_BYTES: usize = 24 * 1024;
pub const MAX_LINK_LIFETIME: u64 = 30 * 24 * 60 * 60;
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AcceptedRecords {
    pub registrations: Vec<NodeRegistrationV1>,
    pub credentials: Vec<CredentialStatusV1>,
    pub issuers: Vec<IssuerStatusV1>,
    pub bindings: Vec<NamespaceBindingV1>,
}
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicySnapshot {
    pub uncertain: bool,
    pub fleet: AcceptedRecords,
    pub membership: BTreeMap<String, AcceptedRecords>,
    pub active_bindings: Vec<NamespaceBindingV1>,
    pub selection: Option<Value>,
}
