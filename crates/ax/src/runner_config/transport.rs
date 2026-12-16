//! The shared peer transport facts of a deployed host configuration.
//!
//! Both host platforms carry the same facts with the same names; only the
//! path flavor (POSIX vs Windows) and the composition of the Aster
//! configuration differ. This module owns the one validator, the one merge
//! rule and the one deployment-side builder, so neither platform re-checks
//! or re-derives them.
//!
//! Serde cannot combine `deny_unknown_fields` with `flatten`, so the shared
//! field declarations are emitted into each platform's configuration struct
//! by [`transport_fields!`]. That macro is the only repetition of the field
//! names and types; the values, validation and merge live here.

use aster_cli_kit::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One dialable peer or policy replica of the peer transport.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerReplica {
    /// Aster node id, 64 lowercase hex characters.
    pub(crate) node_id: String,
    #[serde(default)]
    pub(crate) relay_url: Option<String>,
    #[serde(default)]
    pub(crate) direct_addresses: Vec<String>,
}

/// The transport facts a host configuration carries.
///
/// The serde representation is a flat object with exactly these keys. Unix
/// deployment migration reads and writes these fields in place while
/// preserving the rest of the configuration. The platform structs declare
/// the same fields through [`transport_fields!`] and can reject unknown keys.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct TransportFacts {
    /// Address the Aster node binds, `host:port`.
    pub(crate) bind_address: String,
    /// Fleet policy namespace, 64 lowercase hex characters.
    pub(crate) policy_namespace: String,
    /// Policy replicas to enroll with and synchronize the fleet namespace
    /// from. Empty for the standalone deployment, which imports the fleet
    /// namespace read-only.
    #[serde(default)]
    pub(crate) policy_replicas: Vec<PeerReplica>,
    /// Enrollment audience every admitted credential must name.
    pub(crate) audience: String,
    /// Private enrollment credential chain file for this node.
    pub(crate) credential_file: PathBuf,
    /// Optional fallback fleet read ticket, used when a replica offers none.
    /// Needs a policy replica and is never written by a deployment.
    #[serde(default)]
    pub(crate) policy_read_ticket_file: Option<PathBuf>,
    /// A standalone host serves its retained, root-authored read-only policy.
    #[serde(default)]
    pub(crate) standalone_policy: bool,
    /// Use direct connections only.
    #[serde(default)]
    pub(crate) disable_relays: bool,
    /// Do not contact n0 discovery.
    #[serde(default)]
    pub(crate) disable_discovery: bool,
}

/// The path semantics an absolute-path fact is judged by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathFlavor {
    /// The host running this binary: POSIX `Path::is_absolute`.
    // Only a Unix build (and tests) judges facts by POSIX rules; the portable
    // module still declares the variant on every platform so there is one type.
    #[cfg_attr(not(unix), allow(dead_code))]
    Host,
    /// A Windows host judged from an owner machine that is usually Unix.
    // Only the Windows configuration (and its owner-side tests) uses this
    // flavor; it exists on every platform so there is one type.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    Windows,
}

impl PathFlavor {
    fn is_absolute(self, path: &Path) -> bool {
        match self {
            PathFlavor::Host => path.is_absolute(),
            PathFlavor::Windows => crate::platform::is_windows_absolute(path),
        }
    }

    fn label(self) -> &'static str {
        match self {
            PathFlavor::Host => "path",
            PathFlavor::Windows => "Windows host path",
        }
    }
}

const MAX_REPLICAS: usize = 16;

/// The standalone-ticket refusal, the one sentence, on both flavors. The
/// incoming binary's deploy-mode configuration check classifies refusals by
/// this sentence, so it must not change without the classifier.
#[cfg(unix)]
pub(crate) fn is_standalone_ticket_refusal(error: &Error) -> bool {
    error.details().and_then(|details| details["code"].as_str()) == Some("standalone_policy_ticket")
}

pub(crate) const STANDALONE_TICKET_REFUSAL: &str =
    "standalone policy cannot carry a policy read ticket (policy_read_ticket_file)";

fn identity(value: &str, label: &str) -> Result<()> {
    aster_exec::policy::parse_node_id(value)
        .map(|_| ())
        .ok_or_else(|| Error::usage(format!("{label} must be 64 lowercase hex characters")))
}

/// The single validation path for the shared transport facts.
pub(crate) fn validate(facts: &TransportFacts, flavor: PathFlavor) -> Result<()> {
    if facts.bind_address.parse::<std::net::SocketAddr>().is_err() {
        return Err(Error::usage(
            "peer bind address must be an IP socket address such as 127.0.0.1:47001",
        ));
    }
    if facts.audience.trim().is_empty() {
        return Err(Error::usage("peer transport requires a non-empty audience"));
    }
    identity(&facts.policy_namespace, "policy namespace")?;
    if !flavor.is_absolute(&facts.credential_file) {
        return Err(Error::usage(format!(
            "peer credential file must be an absolute {}",
            flavor.label()
        )));
    }
    if facts.policy_replicas.len() > MAX_REPLICAS {
        return Err(Error::usage(
            "peer transport accepts at most 16 policy replicas",
        ));
    }
    for replica in &facts.policy_replicas {
        identity(&replica.node_id, "peer replica node id")?;
    }
    if facts.standalone_policy && facts.policy_read_ticket_file.is_some() {
        // The recovery differs by platform: a Unix redeploy migrates the
        // deployment-owned ticket, while a Windows redeploy would refuse the
        // same configuration again, so it needs the explicit reset.
        let recovery = match flavor {
            PathFlavor::Host => {
                "run `ax deploy ssh` from the owner machine to migrate the deployment-owned ticket"
            }
            PathFlavor::Windows => {
                "remove the field, or reset the host (`ax undeploy ssh --purge`, then `ax deploy ssh`)"
            }
        };
        return Err(
            Error::usage(format!("{STANDALONE_TICKET_REFUSAL}; {recovery}"))
                .with_details(serde_json::json!({"code": "standalone_policy_ticket"})),
        );
    }
    if let Some(path) = &facts.policy_read_ticket_file {
        if !flavor.is_absolute(path) {
            return Err(Error::usage(format!(
                "policy read ticket file must be an absolute {}",
                flavor.label()
            )));
        }
        if facts.policy_replicas.is_empty() {
            return Err(Error::usage(
                "policy read ticket needs at least one policy replica",
            ));
        }
    }
    if facts.standalone_policy {
        if !facts.policy_replicas.is_empty() {
            return Err(Error::usage(
                "standalone policy cannot mix replica bootstrap",
            ));
        }
    } else if facts.policy_replicas.is_empty() {
        return Err(Error::usage(
            "a non-standalone host requires at least one policy replica",
        ));
    }
    Ok(())
}

/// The single merge path for the shared transport facts.
///
/// Identity and trust facts must match exactly. Routing and access facts are
/// preserved from an existing configuration, so operator edits survive a
/// redeploy. A retained ticket the deployment itself wrote is removed; any
/// other retained ticket is refused rather than silently carried. An absent
/// existing configuration (a local-only host) is upgraded to the generated
/// facts; the caller keeps the rule that a deployed configuration is never
/// downgraded.
pub(crate) fn merge(
    existing: Option<&TransportFacts>,
    generated: &TransportFacts,
    deployment_owned_tickets: &[PathBuf],
) -> Result<TransportFacts> {
    // Deployments no longer mint a read ticket, so the generated facts
    // must never carry one; a ticket can only come from an existing config.
    debug_assert!(
        generated.policy_read_ticket_file.is_none(),
        "generated transport facts must not carry a policy read ticket"
    );
    let Some(existing) = existing else {
        return Ok(generated.clone());
    };
    for (field, same) in [
        (
            "policy_namespace",
            existing.policy_namespace == generated.policy_namespace,
        ),
        ("audience", existing.audience == generated.audience),
        (
            "credential_file",
            existing.credential_file == generated.credential_file,
        ),
        (
            "standalone_policy",
            existing.standalone_policy == generated.standalone_policy,
        ),
    ] {
        if !same {
            return Err(Error::new(
                ErrorKind::Denied,
                format!("runner {field} changed; explicit migration is required"),
            ));
        }
    }
    let policy_read_ticket_file = match &existing.policy_read_ticket_file {
        None => None,
        Some(path) if deployment_owned_tickets.contains(path) => None,
        Some(path) => {
            return Err(Error::new(
                ErrorKind::Denied,
                format!(
                    "this host retains policy_read_ticket_file ({}); the deployment does not own it. Remove the field to migrate explicitly",
                    path.display()
                ),
            ));
        }
    };
    Ok(TransportFacts {
        bind_address: existing.bind_address.clone(),
        policy_namespace: generated.policy_namespace.clone(),
        policy_replicas: existing.policy_replicas.clone(),
        audience: generated.audience.clone(),
        credential_file: generated.credential_file.clone(),
        policy_read_ticket_file,
        standalone_policy: generated.standalone_policy,
        disable_relays: existing.disable_relays,
        disable_discovery: existing.disable_discovery,
    })
}

/// The facts a deployment writes: the standalone read-only policy shape.
///
/// Deployment creates these facts when absent and never rewrites an existing
/// replica set. Both deploy writers build their values here, so there is one
/// set of fact values per deployment, not one per platform.
pub(crate) fn deployment(
    bind_address: impl Into<String>,
    policy_namespace: impl Into<String>,
    audience: impl Into<String>,
    credential_file: impl Into<PathBuf>,
    disable_relays: bool,
    disable_discovery: bool,
) -> TransportFacts {
    TransportFacts {
        bind_address: bind_address.into(),
        policy_namespace: policy_namespace.into(),
        policy_replicas: Vec::new(),
        audience: audience.into(),
        credential_file: credential_file.into(),
        policy_read_ticket_file: None,
        standalone_policy: true,
        disable_relays,
        disable_discovery,
    }
}

/// The shared composition assertion: a standalone host must serve a policy
/// document it can only read. Aster never narrows an existing write
/// capability on a read import, so a locally writable namespace reports
/// `Write` and must be refused rather than silently serving as if read-only.
pub(crate) async fn assert_standalone_read_only(enrollment: &ax_runtime::sdk::Node) -> Result<()> {
    let document = enrollment.policy_document().await?.ok_or_else(|| {
        Error::new(
            ErrorKind::Unavailable,
            "the enrolled host requires a policy document",
        )
    })?;
    if document.authority_report().await?.access() != ax_runtime::sdk::LocalAccess::Read {
        return Err(Error::new(
            ErrorKind::Denied,
            "standalone API retains policy write authority; explicit owner migration is required",
        ));
    }
    Ok(())
}

/// The credential file path a system deployment writes. [`merge`] refuses any
/// credential byte-unequal to the generated one, so the deploy-mode
/// configuration check requires exactly the path the running deployment's
/// Configure step generates — [`deployment_credential_file`], which is this
/// constant for a system runner and the config directory's `host.chain` for
/// a user runner. The rule lives here so Configure and the check agree on one
/// spelling per mode.
#[cfg(unix)]
pub(crate) const DEPLOYED_CREDENTIAL_FILE: &str = "/etc/ax/host.chain";

/// The credential file path a deployment writes for its mode: beside the
/// deployed configuration for a user runner, the fixed system path otherwise.
/// The user-mode Configure step overrides the generated credential to this
/// path, so a deployment-written configuration always carries the value this
/// function returns for its mode; the deploy-mode configuration check
/// requires the same value before it will classify a retained ticket as the
/// deployment's to migrate. Unix-only: its two consumers are the Unix host's
/// check and the Unix user-mode Configure, and an unused function on a
/// Windows test build would fail the `-D warnings` clippy gate.
#[cfg(unix)]
pub(crate) fn deployment_credential_file(config_dir: &Path, user_mode: bool) -> PathBuf {
    if user_mode {
        config_dir.join("host.chain")
    } else {
        PathBuf::from(DEPLOYED_CREDENTIAL_FILE)
    }
}

/// The ticket path a deployment itself would have written: beside the host
/// credential. A retained ticket at any other path is not the deployment's,
/// and [`merge`] refuses it. The rule lives here so the deployment's Configure
/// step and the incoming binary's configuration check (`ax internal
/// config-check --deploy`) classify tickets identically.
#[cfg(unix)]
pub(crate) fn deployment_owned_ticket(facts: &TransportFacts) -> Option<std::path::PathBuf> {
    facts
        .credential_file
        .parent()
        .map(|parent| parent.join("policy.ticket"))
}

/// Read the shared facts out of a configuration object.
///
/// Unknown keys are ignored: the caller's configuration object also carries
/// platform fields. Use [`write_facts_into`] to write them back after a merge.
#[cfg(unix)]
pub(crate) fn facts_from_value(value: &serde_json::Value) -> Result<TransportFacts> {
    #[derive(Deserialize)]
    struct View {
        #[serde(flatten)]
        facts: TransportFacts,
    }
    serde_json::from_value::<View>(value.clone())
        .map(|view| view.facts)
        .map_err(|error| {
            Error::new(
                ErrorKind::Usage,
                format!("invalid transport configuration: {error}; explicit migration is required"),
            )
        })
}

/// Replace the shared fact keys of a configuration object in place.
#[cfg(unix)]
pub(crate) fn write_facts_into(
    value: &mut serde_json::Value,
    facts: &TransportFacts,
) -> Result<()> {
    let serialized = serde_json::to_value(facts)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| Error::usage("host configuration must be a JSON object"))?;
    let values = serialized
        .as_object()
        .ok_or_else(|| Error::usage("transport facts must serialize to a JSON object"))?;
    for (key, value) in values {
        object.insert(key.clone(), value.clone());
    }
    Ok(())
}

/// Declare a host configuration struct with the shared transport facts.
///
/// Serde cannot combine `deny_unknown_fields` with `flatten`, and a macro
/// cannot expand to struct fields alone, so this macro emits the whole struct:
/// the platform fields follow the attributes, and the shared fact fields are
/// appended. Names and types are declared here and nowhere else.
///
/// * `required`: the facts are always present (a Unix host has no local-only
///   mode). `transport()` returns them directly.
/// * `optional`: the struct must also declare `pub(crate) peer_transport:
///   bool` among its platform fields. The facts are optional and the generated
///   `transport()` applies the mode/all-or-none rule; `set_transport` writes
///   them back.
macro_rules! transport_fields {
    (
        $(#[$attribute:meta])*
        $vis:vis struct $name:ident {
            $($platform:tt)*
        }
        required
    ) => {
        $(#[$attribute])*
        #[serde(deny_unknown_fields)]
        $vis struct $name {
            $($platform)*
            /// Address the Aster node binds, `host:port`.
            pub(crate) bind_address: String,
            /// Fleet policy namespace, 64 lowercase hex characters.
            pub(crate) policy_namespace: String,
            /// Policy replicas to enroll with and synchronize the fleet
            /// namespace from.
            pub(crate) policy_replicas: Vec<$crate::runner_config::transport::PeerReplica>,
            /// Enrollment audience every admitted credential must name.
            pub(crate) audience: String,
            /// Private enrollment credential chain file for this node.
            pub(crate) credential_file: std::path::PathBuf,
            /// Optional fallback fleet read ticket; needs a policy replica.
            #[serde(default)]
            pub(crate) policy_read_ticket_file: Option<std::path::PathBuf>,
            /// A standalone host serves a retained, root-authored read-only policy.
            #[serde(default)]
            pub(crate) standalone_policy: bool,
            /// Use direct connections only.
            #[serde(default)]
            pub(crate) disable_relays: bool,
            /// Do not contact n0 discovery.
            #[serde(default)]
            pub(crate) disable_discovery: bool,
        }

        impl $name {
            /// The transport facts this configuration always carries.
            pub(crate) fn transport(&self) -> $crate::runner_config::transport::TransportFacts {
                $crate::runner_config::transport::TransportFacts {
                    bind_address: self.bind_address.clone(),
                    policy_namespace: self.policy_namespace.clone(),
                    policy_replicas: self.policy_replicas.clone(),
                    audience: self.audience.clone(),
                    credential_file: self.credential_file.clone(),
                    policy_read_ticket_file: self.policy_read_ticket_file.clone(),
                    standalone_policy: self.standalone_policy,
                    disable_relays: self.disable_relays,
                    disable_discovery: self.disable_discovery,
                }
            }
        }
    };
    (
        $(#[$attribute:meta])*
        $vis:vis struct $name:ident {
            $($platform:tt)*
        }
        optional
    ) => {
        $(#[$attribute])*
        #[serde(deny_unknown_fields)]
        $vis struct $name {
            $($platform)*
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) bind_address: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) policy_namespace: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) policy_replicas: Option<Vec<$crate::runner_config::transport::PeerReplica>>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) audience: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) credential_file: Option<std::path::PathBuf>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) policy_read_ticket_file: Option<std::path::PathBuf>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) standalone_policy: Option<bool>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) disable_relays: Option<bool>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub(crate) disable_discovery: Option<bool>,
        }

        impl $name {
            /// The configured transport facts, applying the mode rule: the
            /// mode value `true` requires every fact; `false` forbids any.
            /// A partial set is a typed usage error naming the key, never a
            /// silent local-only host.
            pub(crate) fn transport(
                &self,
            ) -> aster_cli_kit::Result<
                Option<$crate::runner_config::transport::TransportFacts>,
            > {
                let required: [(&str, bool); 8] = [
                    ("bind_address", self.bind_address.is_some()),
                    ("policy_namespace", self.policy_namespace.is_some()),
                    ("policy_replicas", self.policy_replicas.is_some()),
                    ("audience", self.audience.is_some()),
                    ("credential_file", self.credential_file.is_some()),
                    ("standalone_policy", self.standalone_policy.is_some()),
                    ("disable_relays", self.disable_relays.is_some()),
                    ("disable_discovery", self.disable_discovery.is_some()),
                ];
                let stray: [(&str, bool); 9] = [
                    ("bind_address", self.bind_address.is_some()),
                    ("policy_namespace", self.policy_namespace.is_some()),
                    ("policy_replicas", self.policy_replicas.is_some()),
                    ("audience", self.audience.is_some()),
                    ("credential_file", self.credential_file.is_some()),
                    (
                        "policy_read_ticket_file",
                        self.policy_read_ticket_file.is_some(),
                    ),
                    ("standalone_policy", self.standalone_policy.is_some()),
                    ("disable_relays", self.disable_relays.is_some()),
                    ("disable_discovery", self.disable_discovery.is_some()),
                ];
                if self.peer_transport {
                    if let Some((key, _)) =
                        required.iter().find(|(_, present)| !present)
                    {
                        return Err(aster_cli_kit::Error::usage(format!(
                            "peer_transport is true but `{key}` is missing"
                        )));
                    }
                    Ok(Some($crate::runner_config::transport::TransportFacts {
                        // The all-or-none check above proves every one is set.
                        bind_address: self.bind_address.clone().unwrap_or_default(),
                        policy_namespace: self.policy_namespace.clone().unwrap_or_default(),
                        policy_replicas: self.policy_replicas.clone().unwrap_or_default(),
                        audience: self.audience.clone().unwrap_or_default(),
                        credential_file: self.credential_file.clone().unwrap_or_default(),
                        policy_read_ticket_file: self.policy_read_ticket_file.clone(),
                        standalone_policy: self.standalone_policy.unwrap_or_default(),
                        disable_relays: self.disable_relays.unwrap_or_default(),
                        disable_discovery: self.disable_discovery.unwrap_or_default(),
                    }))
                } else {
                    if let Some((key, _)) = stray.iter().find(|(_, present)| *present) {
                        return Err(aster_cli_kit::Error::usage(format!(
                            "peer_transport is false but `{key}` is set; remove it or set peer_transport: true"
                        )));
                    }
                    Ok(None)
                }
            }

            /// Replace the shared facts and the mode value together.
            pub(crate) fn set_transport(
                &mut self,
                facts: Option<&$crate::runner_config::transport::TransportFacts>,
            ) {
                self.peer_transport = facts.is_some();
                self.bind_address = facts.map(|facts| facts.bind_address.clone());
                self.policy_namespace = facts.map(|facts| facts.policy_namespace.clone());
                self.policy_replicas = facts.map(|facts| facts.policy_replicas.clone());
                self.audience = facts.map(|facts| facts.audience.clone());
                self.credential_file = facts.map(|facts| facts.credential_file.clone());
                self.policy_read_ticket_file =
                    facts.and_then(|facts| facts.policy_read_ticket_file.clone());
                self.standalone_policy = facts.map(|facts| facts.standalone_policy);
                self.disable_relays = facts.map(|facts| facts.disable_relays);
                self.disable_discovery = facts.map(|facts| facts.disable_discovery);
            }
        }
    };
}

pub(crate) use transport_fields;
