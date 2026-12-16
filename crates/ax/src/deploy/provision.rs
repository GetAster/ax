//! The SSH-authorized root provisioning side. No private key is returned.
use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::runner_config::transport;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod lock_protocol;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod user;
#[cfg(target_os = "windows")]
mod windows;

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(super) enum Action {
    /// `--run-as` is a Linux system-mode account. The Windows provisioner
    /// always uses the SSH account, so the value is ignored there.
    Prepare(String),
    Configure,
    Address,
    Start,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub node_id: String,
    pub api_uid: u32,
    pub api_gid: u32,
    pub payload_uid: u32,
    pub payload_gid: u32,
    pub payload_groups: Vec<u32>,
    pub account: String,
    pub home: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Configure {
    pub registration_grant: crate::messaging::provisioning::SignedGrant,
    pub root: String,
    pub namespace: String,
    pub audience: String,
    pub credential: String,
    pub delegation: String,
    pub owner: String,
    pub credential_scopes: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Address {
    pub node_id: String,
    pub relay_url: Option<String>,
    pub direct_addresses: Vec<String>,
    pub enrollment_expires_at: Option<u64>,
}

/// The Windows host's prepared identity and paths. `prepare-runner` returns
/// this; every later step re-reads the retained copy and refuses a change.
/// Paths are strings so the owner judges them with Windows semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WindowsPrepared {
    pub node_id: String,
    pub account: String,
    pub home: String,
    pub state_directory: String,
    pub config_path: String,
    pub node_key_file: String,
    pub registration_grant_file: String,
    pub credential_file: String,
    pub discovery_file: String,
    pub launcher: String,
    pub host_log: String,
}

/// The owner-to-host configure request. It carries only public trust values,
/// the host's enrollment chain and the root-signed registration grant; no
/// owner private key, namespace write secret or caller key is included.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WindowsConfigure {
    pub root: String,
    pub namespace: String,
    pub audience: String,
    pub credential: String,
    pub registration_grant: crate::messaging::provisioning::SignedGrant,
    pub bind_address: String,
    pub disable_relays: bool,
    pub disable_discovery: bool,
}

pub(super) async fn run(ctx: &Ctx, marker: &str, action: Action, user_mode: bool) -> Result<()> {
    if !marker.starts_with("AX_DEPLOY_")
        || marker.len() > 80
        || !marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::usage("invalid deployment marker"));
    }
    #[cfg(target_os = "linux")]
    {
        let value = if user_mode {
            user::run(action).await?
        } else {
            linux::run(action).await?
        };
        ctx.print(&format!("{marker}{value}"))
    }
    #[cfg(target_os = "macos")]
    {
        if !user_mode {
            return Err(Error::usage(
                "macOS runners use the logged-in account; omit --system",
            ));
        }
        let value = user::run(action).await?;
        ctx.print(&format!("{marker}{value}"))
    }
    #[cfg(target_os = "windows")]
    {
        // The SSH account is always the runner account on Windows; `--user`
        // and the Linux-only `--run-as` value do not select another identity.
        let _ = user_mode;
        let value = windows::run(action).await?;
        ctx.print(&format!("{marker}{value}"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (ctx, action, user_mode);
        Err(Error::new(
            ErrorKind::Unavailable,
            "runner provisioning requires Linux system mode",
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn server_config(prepared: &Prepared, request: &Configure) -> Value {
    let operations = json!(["discover", "submit", "status", "output", "watch", "cancel"]);
    let mut config = json!({
        "state_directory":"/var/lib/ax",
        "root_public_key":request.root,
        "helper_socket":"/run/ax/helper.sock",
        "issuer":{"delegation_file":"/etc/ax/issuer.chain","owner":request.owner,"invite_scopes":["aster.exec"]},
        "ceiling":{"version":1,"target_id":prepared.node_id,"account_alias":prepared.account,
            "default_profile":"open","enabled_profiles":["open"],"enabled_operations":operations,
            "cwd_roots":["/"],"max_timeout_ms":0,"credential_scopes":request.credential_scopes.unwrap_or(true),
            "max_output_bytes":aster_exec::contract::MAX_OUTPUT_BYTES,"denied_callers":[]},
        "resource_limits":{"cpu_millis_per_second":null,"memory_bytes":null,"processes":null,"file_bytes":null},
        "messaging":{
            "grant_file":"/etc/ax/registration-grant.json", "inbox":"/var/lib/ax/inbox.db",
            "registration_socket":"/run/ax-messaging/registration.sock",
            "registration_principal":{
                "platform":"unix","uid":prepared.payload_uid,"gid":prepared.payload_gid
            },
            "discovery_file":"/etc/ax-messaging.json"
        },
        "audit":null,"local_audit_directory":null, "reconcile_interval_ms":1000
    });
    // The one writer-side facts builder. The Unix deployment writes the
    // standalone read-only shape: no replicas and no read ticket.
    let facts = transport::deployment(
        "0.0.0.0:0",
        request.namespace.clone(),
        request.audience.clone(),
        transport::DEPLOYED_CREDENTIAL_FILE,
        false,
        false,
    );
    transport::write_facts_into(&mut config, &facts)
        .expect("the generated server configuration is a JSON object");
    config
}

/// Keep owner configuration while refusing changes to identity, trust or role.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn preserve_owner_config(
    mut old: Value,
    generated: Value,
    credential_scopes: Option<bool>,
) -> Result<Value> {
    for field in [
        "state_directory",
        "root_public_key",
        "helper_socket",
        "user_supervisor",
    ] {
        if old[field] != generated[field] {
            return Err(Error::new(
                ErrorKind::Denied,
                format!("runner {field} changed; explicit migration is required"),
            ));
        }
    }
    // The shared transport facts have one merge rule: identity/trust must
    // match, routing/access is preserved, and the deployment's own historical
    // read ticket is removed. Any other retained ticket is refused.
    let old_facts = transport::facts_from_value(&old)?;
    let generated_facts = transport::facts_from_value(&generated)?;
    let owned: Vec<std::path::PathBuf> = transport::deployment_owned_ticket(&generated_facts)
        .into_iter()
        .collect();
    let facts = transport::merge(Some(&old_facts), &generated_facts, &owned)?;
    // Refuse to write facts the host would reject at load: a hand-edited old
    // config must fail the deployment with a clear error, not the next start.
    // The Unix provision path always writes POSIX paths; this module is also
    // compiled into test builds on other hosts, where the host's own path
    // rules cannot judge them, so the check is a Unix-build check.
    #[cfg(unix)]
    transport::validate(&facts, transport::PathFlavor::Host)?;
    // The merge removed the deployment's own historical ticket from the
    // configuration. Remember the now-unreferenced file but delete it only
    // after every refusal below: a refused redeploy must leave both the
    // configuration and the file it may still name intact.
    let removed_ticket = old_facts
        .policy_read_ticket_file
        .as_ref()
        .filter(|path| owned.contains(path) && facts.policy_read_ticket_file.is_none())
        .cloned();
    transport::write_facts_into(&mut old, &facts)?;
    for field in ["target_id", "account_alias"] {
        if old["ceiling"][field] != generated["ceiling"][field] {
            return Err(Error::new(
                ErrorKind::Denied,
                "execution identity changed; explicit migration is required",
            ));
        }
    }
    if old.get("messaging").is_none() {
        if let Some(messaging) = generated.get("messaging") {
            old["messaging"] = messaging.clone();
        }
    } else if old["messaging"] != generated["messaging"] {
        return Err(Error::new(
            ErrorKind::Denied,
            if crate::messaging::provisioning::is_legacy_messaging_section(&old["messaging"]) {
                "this node's messaging configuration is a pre-v1 section; reset it on the node with `ax messaging reset` before redeploying"
            } else {
                "messaging identity or access changed; explicit migration is required"
            },
        ));
    }
    if old.get("issuer").is_none() {
        if let Some(issuer) = generated.get("issuer") {
            old["issuer"] = issuer.clone();
        }
    } else if old["issuer"] != generated["issuer"] {
        return Err(Error::new(
            ErrorKind::Denied,
            "issuer configuration changed; explicit migration is required",
        ));
    }
    if let Some(enabled) = credential_scopes {
        old["ceiling"]["credential_scopes"] = json!(enabled);
    }
    // Every refusal passed: the deployment removes its own historical ticket
    // file now, best effort, so a rollback to the previous release never
    // points the configuration at a file this migration deleted.
    if let Some(path) = &removed_ticket {
        let _ = std::fs::remove_file(path);
    }
    Ok(old)
}
