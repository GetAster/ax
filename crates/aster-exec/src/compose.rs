//! Authoritative Exec service composition shared by deployed hosts and the
//! local launch target. Every caller of [`compose`] gets the same grant
//! store, root-authored policy document, ledger and admission wiring; only the
//! surrounding host or broker differs. On Unix, `compose_local` builds the same
//! service for the one caller that is this node itself.
use crate::{
    authorization::LocalCeilingV1,
    ledger::RequestLedger,
    policy::{ExecGrantStore, parse_node_id},
    service::{
        DocsGrantProvider, EnrollmentAdmission, ExecAudit, ExecRuntime, ExecService, GrantProvider,
    },
};
// The local launch service is composed on Unix hosts only; the Windows host
// supervises its launches without an Exec service.
#[cfg(unix)]
use crate::{
    contract::{ExecErrorCodeV1, ExecErrorV1},
    policy::ExecGrantV1,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Grant-source selection failures a host classifies as configuration errors.
#[derive(Debug)]
pub enum GrantSourceError {
    /// More than one Exec-grants namespace is bound for the node.
    Ambiguous,
    /// The bound namespace is not a canonical node identity.
    InvalidNamespace,
}

impl std::fmt::Display for GrantSourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Ambiguous => "more than one Exec-grant namespace is bound for this node",
            Self::InvalidNamespace => "Exec-grant namespace is not a node identity",
        })
    }
}

impl std::error::Error for GrantSourceError {}

/// The root-authored namespace that carries Exec grants for one target.
pub struct GrantSource {
    /// Identifier of the root-authored policy namespace.
    pub namespace: [u8; 32],
    /// Open document from that namespace for live grant reads.
    pub document: ax_runtime::sdk::Doc,
    /// Grant store file name below the caller's state directory. A rotation
    /// changes the namespace, so grant state for an older root is not read.
    pub state_file: String,
}

impl GrantSource {
    /// Resolve the deployed host's grant namespace the way its enrollment
    /// binds it: an explicit Exec-grants namespace when one exists, otherwise
    /// the fleet namespace.
    pub async fn for_host(
        enrollment: &ax_runtime::sdk::Node,
        fleet_namespace: [u8; 32],
        configured_namespace: [u8; 32],
        fleet_document: ax_runtime::sdk::Doc,
    ) -> std::result::Result<Self, GrantSourceError> {
        let status = enrollment
            .enrollment_status()
            .map_err(|_| GrantSourceError::InvalidNamespace)?;
        let mut bound: Vec<_> = status
            .bound_policy_documents
            .iter()
            .filter(|binding| binding["purpose"] == "exec_grants")
            .collect();
        if bound.len() > 1 {
            return Err(GrantSourceError::Ambiguous);
        }
        Ok(match bound.pop() {
            Some(binding) => {
                let namespace_text = binding["namespace"]
                    .as_str()
                    .ok_or(GrantSourceError::InvalidNamespace)?;
                let namespace =
                    parse_node_id(namespace_text).ok_or(GrantSourceError::InvalidNamespace)?;
                // The binding names a document the node holds: one it does
                // not hold is as unusable as one it cannot open.
                let document = enrollment
                    .docs()
                    .open(ax_runtime::sdk::NamespaceId::from_bytes(namespace))
                    .await
                    .map_err(|_| GrantSourceError::InvalidNamespace)?
                    .ok_or(GrantSourceError::InvalidNamespace)?;
                Self {
                    namespace,
                    document,
                    state_file: format!("grants-{namespace_text}.redb"),
                }
            }
            None if fleet_namespace == configured_namespace => Self {
                namespace: fleet_namespace,
                document: fleet_document,
                state_file: "grants.redb".into(),
            },
            None => Self {
                namespace: fleet_namespace,
                document: fleet_document,
                state_file: format!("grants-{}.redb", hex::encode(fleet_namespace)),
            },
        })
    }
}

/// Everything [`compose`] needs that is not selected by the calling host.
pub struct ServiceSpec {
    /// Host-installed authorization limits for this target.
    pub ceiling: LocalCeilingV1,
    /// Live enrollment checker for authenticated peers.
    pub enrollment: Arc<dyn EnrollmentAdmission>,
    /// Policy document and namespace selected for this target.
    pub grants: GrantSource,
    /// Where to retain observed grant revisions and denial watermarks.
    pub grant_store_path: PathBuf,
    /// Pinned fleet root authorized to issue grants.
    pub root: [u8; 32],
    /// Fleet audience that grants must name.
    pub audience: String,
    /// Audit sink used when admitting and completing jobs.
    pub audit: Arc<dyn ExecAudit>,
    /// Supervisor backend serving the target.
    pub runtime: Arc<dyn ExecRuntime>,
    /// Where to retain submission reservations across restarts.
    pub ledger_path: PathBuf,
}

/// Build the one authorized Exec service implementation. Admission, grants,
/// ceilings, audit and runtime stay independent checks; the service never
/// admits a request by trusting a component the caller supplied.
pub fn compose(spec: ServiceSpec) -> Result<ExecService> {
    let store = ExecGrantStore::open(
        &spec.grant_store_path,
        spec.root,
        spec.grants.namespace,
        spec.audience,
    )?;
    assemble(
        spec.ceiling,
        spec.enrollment,
        Arc::new(DocsGrantProvider {
            store: Arc::new(store),
            document: spec.grants.document,
        }),
        spec.audit,
        spec.runtime,
        &spec.ledger_path,
    )
}

/// Inputs for the service that runs this node's own supervised launches.
#[cfg(unix)]
pub struct LocalServiceSpec {
    /// Host-installed authorization limits for the local target.
    pub ceiling: LocalCeilingV1,
    /// Enrollment checker for the local principal.
    pub enrollment: Arc<dyn EnrollmentAdmission>,
    /// This node's identity: the only caller and the only target.
    pub principal: [u8; 32],
    /// The authority the node's own launches run under. See
    /// `LocalPrincipalGrants`.
    pub grant: ExecGrantV1,
    /// Audit sink used when admitting and completing jobs.
    pub audit: Arc<dyn ExecAudit>,
    /// Supervisor backend serving the local target.
    pub runtime: Arc<dyn ExecRuntime>,
    /// Where to retain local submission reservations across restarts.
    pub ledger_path: PathBuf,
}

/// Build the same Exec service for the node's own launches. Admission, the
/// ceiling, audit and the runtime are checked exactly as for a remote caller;
/// only the grant source differs.
#[cfg(unix)]
pub fn compose_local(spec: LocalServiceSpec) -> Result<ExecService> {
    assemble(
        spec.ceiling,
        spec.enrollment,
        Arc::new(LocalPrincipalGrants {
            principal: spec.principal,
            grant: spec.grant,
        }),
        spec.audit,
        spec.runtime,
        &spec.ledger_path,
    )
}

fn assemble(
    ceiling: LocalCeilingV1,
    enrollment: Arc<dyn EnrollmentAdmission>,
    grants: Arc<dyn GrantProvider>,
    audit: Arc<dyn ExecAudit>,
    runtime: Arc<dyn ExecRuntime>,
    ledger_path: &Path,
) -> Result<ExecService> {
    Ok(ExecService::new(
        ceiling,
        enrollment,
        grants,
        audit,
        runtime,
        RequestLedger::open(ledger_path)?,
    ))
}

/// Exec authority for the node's own supervised launches.
///
/// A messaging host holds a root-signed registration grant naming its node,
/// and the composition verifies that grant before building this provider. The
/// grant returned here is derived from it in memory, the way the service
/// derives credential-scope authority: it is never published or stored, and it
/// answers for exactly one pair, this node calling itself. Every other pair is
/// a definite denial, so the provider can never widen a remote caller's
/// authority.
#[cfg(unix)]
struct LocalPrincipalGrants {
    principal: [u8; 32],
    grant: ExecGrantV1,
}

#[cfg(unix)]
#[async_trait::async_trait]
impl GrantProvider for LocalPrincipalGrants {
    async fn current(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        _now_seconds: u64,
    ) -> std::result::Result<ExecGrantV1, ExecErrorV1> {
        if caller == self.principal && target == self.principal {
            return Ok(self.grant.clone());
        }
        Err(crate::service::error(
            ExecErrorCodeV1::PermissionDenied,
            "Exec grant absent",
        ))
    }

    fn audience(&self) -> Option<String> {
        Some(self.grant.audience.clone())
    }
}

/// The grant store path for a resolved source below `state_directory`.
pub fn grant_store_path(state_directory: &Path, source: &GrantSource) -> PathBuf {
    state_directory.join(&source.state_file)
}
