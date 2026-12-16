//! Owner-side Windows target adapter for `ax deploy ssh`.
//!
//! This is the Windows counterpart of the Unix bootstrap tail: the owner
//! identity, alias/pin/journal bookkeeping, root-signed grant publication and
//! authenticated verification are the same mechanisms. Only remote command
//! execution, the configure payload and the diagnostic request differ:
//!
//! * Remote steps run the installed release binary through a PowerShell
//!   `-EncodedCommand` wrapper with `System.Diagnostics.Process`. The
//!   configure payload travels on the child's stdin, never on a command line,
//!   in a temporary file or in output.
//! * The host node key is generated on the Windows host; only its public id
//!   returns. The journal pins that identity, the root, the caller and the
//!   account, and refuses a changed binding.
//! * The `ExecGrantV1` is root-authored and published into the fleet
//!   namespace, exactly as the Unix flow does; no owner private key or
//!   namespace write secret is sent to Windows.
//! * Verification submits `cmd.exe /C echo ax-deploy-<request id>` through the
//!   real Exec v1 contract. The request id is persisted before configure, so
//!   an interrupted deployment rebuilds a byte-identical request and a retry
//!   either resubmits it (the caller-local journal compares arguments) or
//!   polls the retained job.

use super::*;
use crate::deploy::provision::{WindowsConfigure, WindowsPrepared};
use crate::deploy::ssh::powershell;

/// How long the host may take to compose and report a matching credential.
const HOST_STARTUP_DEADLINE: Duration = Duration::from_secs(60);
/// How long capabilities may lag behind grant publication.
const CAPABILITIES_DEADLINE: Duration = Duration::from_secs(10);
/// How long the diagnostic job may take to reach a terminal state.
const DIAGNOSTIC_DEADLINE: Duration = Duration::from_secs(30);

/// The owner's retained record for one Windows host. It holds no credential
/// and no secret: only the prepared public identity, the root-signed grant,
/// the root-signed registration grant and the diagnostic request identity.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowsHost {
    prepared: WindowsPrepared,
    grant: ExecGrantV1,
    registration_grant: crate::messaging::provisioning::SignedGrant,
    expires_at: u64,
    diagnostic_request: String,
    /// Persisted immediately after the submit is accepted. A retry past the
    /// caller-local reservation horizon polls this job instead of sending a
    /// second diagnostic.
    #[serde(default)]
    diagnostic_job: Option<JobRefV1>,
    diagnostic_complete: bool,
    /// This deployment's own run state, never retained: a fresh journal issued
    /// the root-signed grant, while a deserialized retained journal reused it.
    /// Reported as `authorization.changed`.
    #[serde(skip)]
    grant_changed: bool,
}

/// The deterministic command token. Deriving it from the persisted request id
/// makes a retried request byte-identical, which is what the caller-local
/// journal requires before it resubmits; a random token would turn every
/// interrupted deployment into a conflict.
fn diagnostic_token(request_id: &str) -> String {
    format!("ax-deploy-{request_id}")
}

fn diagnostic_request(request_id: &str, target: &str, cwd: &str) -> Result<ExecRequestV1> {
    Ok(ExecRequestV1 {
        request_id: request_id.to_owned(),
        target_id: target.to_owned(),
        profile: Some("open".into()),
        cwd: cwd.to_owned(),
        executable: "cmd.exe".into(),
        argv: vec!["/C".into(), "echo".into(), diagnostic_token(request_id)],
        environment_overrides: BTreeMap::new(),
        stdin_bytes: None,
        execution_timeout_ms: Some(10000),
        output_limit_bytes: Some(4096),
        on_behalf_of: None,
    })
}

/// A terminal, successful diagnostic: succeeded with a zero or absent exit
/// code. The Windows supervisor omits the code on success and sets it only on
/// failure, so `None` is a success shape, never an unknown one.
fn diagnostic_succeeded(status: &JobStatusV1) -> bool {
    status.state == JobStateV1::Succeeded && matches!(status.exit_code, Some(0) | None)
}

/// PowerShell that runs the installed binary with fixed argv. `read_stdin`
/// streams the SSH channel's bytes into the child's standard input through
/// `System.Diagnostics.Process`; nothing is echoed or written to disk. The
/// script lives in its own file so the native Windows tests run the exact
/// text.
const REMOTE_SCRIPT: &str = include_str!("windows_remote.ps1");

fn remote_script(binary: &str, operation: &str, marker: &str, read_stdin: bool) -> String {
    REMOTE_SCRIPT
        .replace("__BINARY__", &ps_literal(binary))
        .replace("__OPERATION__", operation)
        .replace("__MARKER__", marker)
        .replace("__READ__", if read_stdin { "$true" } else { "$false" })
}

async fn remote(
    connection: &SshConnection,
    binary: &str,
    operation: &str,
    payload: Option<&[u8]>,
) -> Result<Value> {
    let token = marker();
    let script = remote_script(binary, operation, &token, payload.is_some());
    let reply = ssh(
        connection,
        &powershell(&script),
        payload.map(|payload| (None, payload)),
    )
    .await?;
    if reply.code != Some(0) {
        return Err(ssh_error(&reply));
    }
    protocol(&reply.stdout, &token)
}

fn failure(stage: &str, stages: &Stages, error: Error) -> Error {
    super::super::connectivity::failure_with_stages(stage, *stages, error)
}

fn failure_with(stage: &str, stages: &Stages, message: String, extra: Value) -> Error {
    let details = json!({
        "stage": stage,
        "ssh_succeeded": true,
        "installed": true,
        "exec_ready": false,
        "stages": stages,
        "cause": extra,
    });
    Error::new(ErrorKind::Unavailable, message).with_details(details)
}

fn startup_failure(stages: &Stages, message: String, extra: Value) -> Error {
    failure_with("host_startup", stages, message, extra).with_hint(
        "The ax-host task runs only in the signed-in user's interactive session and its log names the composition error (peer transport, Exec runtime, configuration).",
    )
}

/// Errors that escaped publication without a stage are authorization
/// failures by construction: the deployment reached the authenticated tail.
///
/// A publish-stage failure already carries a finer `stage` (for example
/// `aster_enrollment` or `aster_policy_sync` from `connectivity::failure`)
/// but no `stages` object. Attach the deployment's current stage booleans so
/// the CLI hint still names every completed and missing stage; only a detail
/// object with neither field is rewritten as `stage`.
fn ensure_stage(error: Error, stage: &str, stages: &Stages) -> Error {
    match error.details().cloned() {
        Some(details) if details.get("stages").is_some() => error,
        Some(mut details) if details.get("stage").is_some() => {
            details["stages"] = serde_json::to_value(stages).unwrap_or(Value::Null);
            error.with_details(details)
        }
        _ => failure(stage, stages, error),
    }
}

fn validate_prepared(prepared: &WindowsPrepared) -> Result<()> {
    identity(&prepared.node_id)?;
    for (label, value) in [
        ("home", &prepared.home),
        ("state directory", &prepared.state_directory),
        ("configuration", &prepared.config_path),
        ("node key", &prepared.node_key_file),
        ("registration grant", &prepared.registration_grant_file),
        ("credential", &prepared.credential_file),
        ("discovery", &prepared.discovery_file),
        ("launcher", &prepared.launcher),
        ("host log", &prepared.host_log),
    ] {
        if !crate::platform::is_windows_absolute(Path::new(value)) {
            return Err(Error::usage(format!(
                "the Windows host reported a relative {label} path: {value}"
            )));
        }
    }
    if prepared.account.len() < 5
        || !prepared.account.starts_with("S-1-")
        || !prepared
            .account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(Error::usage(
            "the Windows host reported an invalid account identity",
        ));
    }
    Ok(())
}

struct Startup {
    address: sdk::NodeAddr,
    provider: String,
    default_cwd: String,
}

/// Poll the startup diagnostic until the host reports readiness, the prepared
/// identity and account, a routing address, and the credential expiry this
/// deployment issued. Only then does `host_startup` become true: a readiness
/// record with an older credential proves the old process is still running,
/// which is exactly the no-op restart this gate exists to catch.
async fn await_startup(
    connection: &SshConnection,
    prepared: &WindowsPrepared,
    host: &WindowsHost,
    stages: &mut Stages,
) -> Result<Startup> {
    let deadline = tokio::time::Instant::now() + HOST_STARTUP_DEADLINE;
    // One readiness call spans the startup budget and its probe loop runs
    // inside the remote PowerShell session. A failed call (transport start or
    // SSH error) retries until the deadline; successful probes never pay a new
    // session.
    let remaining_ms = || {
        HOST_STARTUP_DEADLINE
            .saturating_sub(deadline.saturating_duration_since(tokio::time::Instant::now()))
            .as_millis()
            .max(300) as u64
    };
    let value = loop {
        match super::super::windows_exec_readiness(connection, remaining_ms()).await {
            Ok(value) => break value,
            Err(error) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(startup_failure(
                        stages,
                        format!(
                            "the Windows host did not become ready: the readiness probe failed: {}",
                            error.message()
                        ),
                        json!({"reason": format!("the readiness probe failed: {}", error.message())}),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    };
    let log_tail = value["log_tail"].as_str().unwrap_or_default().to_owned();
    if value["ready"] != true {
        let reason = value["reason"]
            .as_str()
            .unwrap_or("the Windows host did not report readiness")
            .to_owned();
        return Err(startup_failure(
            stages,
            format!("the Windows host did not become ready: {reason}"),
            json!({"reason": reason, "log_tail": log_tail}),
        ));
    }
    let reported = |field: &str| value[field].as_str().unwrap_or_default().to_owned();
    let node = reported("node_id");
    let target = reported("target_id");
    let account = reported("account_alias");
    let default_cwd = reported("default_cwd");
    if node != prepared.node_id {
        return Err(startup_failure(
            stages,
            format!(
                "the Windows host reported a different node identity ({node}); the prepared identity is {}",
                prepared.node_id
            ),
            json!({"reported_node": node, "expected_node": prepared.node_id, "log_tail": log_tail}),
        ));
    }
    if target != prepared.node_id {
        return Err(startup_failure(
            stages,
            format!(
                "the Windows host reported a different Exec target ({target}); the prepared identity is {}",
                prepared.node_id
            ),
            json!({"reported_target": target, "expected_target": prepared.node_id, "log_tail": log_tail}),
        ));
    }
    if account != prepared.account {
        return Err(startup_failure(
            stages,
            format!(
                "the Windows host is running as account {account}; the prepared account is {}",
                prepared.account
            ),
            json!({"reported_account": account, "expected_account": prepared.account, "log_tail": log_tail}),
        ));
    }
    if default_cwd.is_empty() {
        return Err(startup_failure(
            stages,
            "the Windows host reported no usable default working directory".into(),
            json!({"log_tail": log_tail}),
        ));
    }
    let address = &value["address"];
    let address_node = address["node_id"].as_str().unwrap_or_default();
    if address_node != prepared.node_id {
        return Err(startup_failure(
            stages,
            "the Windows host has not published its routing address".into(),
            json!({"log_tail": log_tail}),
        ));
    }
    let expires = address["enrollment_expires_at"].as_u64();
    if expires != Some(host.expires_at) {
        return Err(startup_failure(
            stages,
            format!(
                "the running Windows host did not apply the credential issued for this deployment (published expiry {expires:?}, expected {})",
                host.expires_at
            ),
            json!({
                "published_expiry": expires,
                "expected_expiry": host.expires_at,
                "log_tail": log_tail,
            }),
        ));
    }
    let direct_addresses = address["direct_addresses"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let relay_url = address["relay_url"].as_str().map(str::to_owned);
    let node_id = prepared.node_id.clone();
    stages.host_startup = true;
    Ok(Startup {
        address: sdk::NodeAddr {
            node_id: sdk::NodeId::from_hex(node_id),
            relay_url,
            direct_addresses,
        },
        provider: reported("provider"),
        default_cwd,
    })
}
/// Publish the root-signed grant and prove the exact command runs on the
/// verified host. This is the only Windows path that sets `exec_ready`.
async fn verify_on(
    ctx: &Ctx,
    prepared: &WindowsPrepared,
    startup: &Startup,
    host: &mut WindowsHost,
    host_path: &Path,
    origin: &crate::origin::Origin,
    stages: &mut Stages,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + CAPABILITIES_DEADLINE;
    loop {
        match crate::exec::bootstrap_call(
            ctx,
            &prepared.node_id,
            "capabilities",
            json!({"target_id": prepared.node_id}),
        )
        .await
        {
            Ok(caps)
                if caps["backend_ready"] == true
                    && caps["target_id"].as_str() == Some(prepared.node_id.as_str()) =>
            {
                break;
            }
            Ok(caps) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(failure_with(
                        "aster_rpc",
                        stages,
                        format!(
                            "the Windows Exec target is not ready: {}",
                            caps["unavailable_reason"]
                                .as_str()
                                .unwrap_or("unknown reason")
                        ),
                        caps,
                    ));
                }
            }
            Err(error) => {
                // A persistent denial is an authorization failure, not a
                // transport diagnosis; retrying cannot grant permission.
                if error.kind() == ErrorKind::Denied {
                    return Err(failure("authorization", stages, error));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(failure("aster_rpc", stages, error));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let connectivity = crate::exec::bootstrap_call(ctx, &prepared.node_id, "connection", ())
        .await
        .map_err(|error| {
            if error.kind() == ErrorKind::Denied {
                failure("authorization", stages, error)
            } else {
                failure("aster_rpc", stages, error)
            }
        })?;
    if connectivity["state"] != "connected" {
        return Err(failure_with(
            "aster_rpc",
            stages,
            "the runner's RPC connection closed during verification".into(),
            connectivity,
        ));
    }
    stages.authenticated_connectivity = true;

    let job = match host.diagnostic_job.clone() {
        Some(job) => {
            // A retained job proves a prior accepted submit under this
            // deployment's grant.
            stages.authorization = true;
            job
        }
        None => {
            let request = diagnostic_request(
                &host.diagnostic_request,
                &prepared.node_id,
                &startup.default_cwd,
            )?;
            let accepted =
                crate::exec::bootstrap_submit(ctx, &prepared.node_id, request, origin.clone())
                    .await
                    .map_err(|error| {
                        if error.kind() == ErrorKind::Denied {
                            failure("authorization", stages, error)
                        } else {
                            failure("exec_verification", stages, error)
                        }
                    })?;
            let job: JobRefV1 =
                serde_json::from_value(accepted.get("job").cloned().unwrap_or(accepted))
                    .map_err(|error| failure("exec_verification", stages, Error::from(error)))?;
            host.diagnostic_job = Some(job.clone());
            save(host_path, &serde_json::to_vec(&host)?)?;
            stages.authorization = true;
            job
        }
    };

    let deadline = tokio::time::Instant::now() + DIAGNOSTIC_DEADLINE;
    let status: JobStatusV1 = loop {
        let status: JobStatusV1 = serde_json::from_value(
            crate::exec::bootstrap_call(ctx, &prepared.node_id, "status", &job)
                .await
                .map_err(|error| failure("exec_verification", stages, error))?,
        )
        .map_err(|error| failure("exec_verification", stages, Error::from(error)))?;
        if status.state.is_terminal() {
            break status;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(failure_with(
                "exec_verification",
                stages,
                "the Windows diagnostic is still pending; retry deployment to reconcile the same request".into(),
                json!({"job": job}),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // A known terminal outcome permits a fresh diagnostic on a later
    // deployment. Pending or ambiguous submissions keep their request id.
    host.diagnostic_complete = true;
    save(host_path, &serde_json::to_vec(&host)?)?;
    if status.state == JobStateV1::Lost {
        return Err(failure_with(
            "exec_verification",
            stages,
            "the Windows diagnostic outcome was lost; reconcile the retained job before starting another diagnostic".into(),
            json!({"job": job}),
        ));
    }
    if !diagnostic_succeeded(&status) {
        return Err(failure_with(
            "exec_verification",
            stages,
            format!(
                "the Windows diagnostic failed (state {:?}, exit code {:?})",
                status.state, status.exit_code
            ),
            json!({"job": job, "state": status.state, "exit_code": status.exit_code}),
        ));
    }
    let output: OutputPageV1 = serde_json::from_value(
        crate::exec::bootstrap_call(
            ctx,
            &prepared.node_id,
            "output",
            OutputRequestV1 {
                job: job.clone(),
                cursor: 0,
                max_bytes: 4096,
            },
        )
        .await
        .map_err(|error| failure("exec_verification", stages, error))?,
    )
    .map_err(|error| failure("exec_verification", stages, Error::from(error)))?;
    let bytes: Vec<u8> = output
        .chunks
        .iter()
        .flat_map(|chunk| chunk.bytes.iter())
        .copied()
        .collect();
    let stdout_only = output
        .chunks
        .iter()
        .all(|chunk| chunk.stream == OutputStreamV1::Stdout);
    let text = String::from_utf8_lossy(&bytes);
    if !output.eof
        || output.truncated
        || !stdout_only
        || text.trim() != diagnostic_token(&host.diagnostic_request)
    {
        return Err(failure_with(
            "exec_verification",
            stages,
            "the Windows diagnostic output did not match the issued command".into(),
            json!({
                "job": job,
                "eof": output.eof,
                "truncated": output.truncated,
                "stdout_only": stdout_only,
                "output": text.trim(),
            }),
        ));
    }
    stages.successful_execution = true;
    Ok(json!({
        "kind": "windows-host",
        "node": prepared.node_id,
        "target": prepared.node_id,
        "account": prepared.account,
        "provider": startup.provider,
        "default_cwd": startup.default_cwd,
        "direct_addresses": startup.address.direct_addresses,
        "diagnostic_job": job,
        "connectivity": connectivity,
        // Honest publication record: a fresh host journal issued a new grant;
        // a redeploy reuses the retained root-signed record. The revision is
        // the retained grant's own.
        "authorization": {
            "grant_revision": host.grant.revision,
            "changed": host.grant_changed,
        },
        "note": "The runner and this machine are registered with the root, so they stay admitted after the enrollment credentials expire. SSH-key removal and undeploy do not revoke Aster credentials or registrations; use ax enroll revoke.",
    }))
}

pub(crate) async fn provision(
    ctx: &Ctx,
    args: &SshArgs,
    report: &Deployment,
    origin: &crate::origin::Origin,
    progress: &progress::Progress,
    stages: &mut Stages,
) -> Result<Value> {
    super::require_protocol(report.installation.as_ref())
        .map_err(|error| failure("installation", stages, error))?;
    if let Some(name) = args.name.as_deref() {
        super::super::validate_runner_name(name).map_err(|error| {
            failure(
                "authorization_record",
                stages,
                Error::new(ErrorKind::Usage, error.message().to_owned()),
            )
        })?;
    }
    let binary = report
        .installation
        .as_ref()
        .and_then(|installed| installed["binary"].as_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            failure(
                "installation",
                stages,
                Error::usage("the Windows installation report has no binary path"),
            )
        })?;
    if !crate::platform::is_windows_absolute(Path::new(binary)) {
        return Err(failure(
            "installation",
            stages,
            Error::usage("the Windows installation report has an invalid binary path"),
        ));
    }
    progress.note("Preparing the owner identity");
    let local =
        super::Local::open(ctx).map_err(|error| failure("owner_identity", stages, error))?;
    let journal_dir = local.dir.join("windows-hosts");
    private_dir(&journal_dir)
        .map_err(|error| failure("authorization_record", stages, error.into()))?;

    let prepared: WindowsPrepared = serde_json::from_value(
        progress
            .stage(
                "Preparing the Windows host identity",
                remote(&args.connection, binary, "prepare-runner", None),
            )
            .await
            .map_err(|error| failure("host_identity", stages, error))?,
    )
    .map_err(|error| failure("host_identity", stages, Error::from(error)))?;
    validate_prepared(&prepared).map_err(|error| failure("host_identity", stages, error))?;

    let alias = args
        .name
        .as_deref()
        .unwrap_or(&args.connection.destination)
        .to_owned();
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    // Refuse a conflicting saved name before any host configuration write.
    // Only the remote install may already exist; no host identity or
    // configuration is replaced first.
    if let Some(message) = super::super::handlers::saved_runner_alias_conflict(
        cfg.profiles.get(&profile),
        &alias,
        &prepared.node_id,
    ) {
        return Err(failure(
            "authorization_record",
            stages,
            Error::new(ErrorKind::Denied, message),
        ));
    }
    use sha2::{Digest, Sha256};
    let pin_path = local.dir.join("ssh-pins").join(format!(
        "windows-{}.json",
        hex::encode(Sha256::digest(args.connection.destination.as_bytes()))
    ));
    super::super::handlers::check_and_save_runner_pin(&pin_path, &prepared)
        .map_err(|error| failure("authorization_record", stages, error))?;

    let host_path = journal_dir.join(format!("{}.json", prepared.node_id));
    // A fresh journal issues the root-signed grant; a retained journal reuses
    // it. `WindowsHost::grant_changed` carries that fact without being
    // persisted and is reported after publication.
    let mut host = if host_path.exists() {
        let host: WindowsHost =
            serde_json::from_slice(&crate::files::read_bounded(&host_path, 65536, true)?)?;
        if !super::super::journal_binding_matches(
            &host.prepared,
            &prepared,
            &host.grant.issuer,
            &host.grant.caller,
            &local.root.public_key_hex(),
            &local.caller.public_key_hex(),
        ) {
            return Err(failure(
                "authorization_record",
                stages,
                Error::new(
                    ErrorKind::Denied,
                    "runner pin/account binding changed; refusing automatic replacement",
                ),
            ));
        }
        host
    } else {
        WindowsHost {
            prepared: prepared.clone(),
            registration_grant: crate::messaging::provisioning::issue(
                local.root.as_bytes(),
                identity(&prepared.node_id)?,
            )?,
            expires_at: 0,
            diagnostic_request: uuid::Uuid::new_v4().to_string(),
            diagnostic_job: None,
            diagnostic_complete: false,
            grant_changed: true,
            grant: ExecGrantV1 {
                version: 1,
                issuer: local.root.public_key_hex(),
                audience: local.audience.clone(),
                caller: local.caller.public_key_hex(),
                target: prepared.node_id.clone(),
                revision: 1,
                issued_at: now()?,
                not_before: None,
                expires_at: None,
                status: GrantStatusV1::Active,
                account_alias: prepared.account.clone(),
                profiles: vec!["open".into()],
                operations: vec![
                    ExecOperationV1::Discover,
                    ExecOperationV1::Submit,
                    ExecOperationV1::Status,
                    ExecOperationV1::Output,
                    ExecOperationV1::Watch,
                    ExecOperationV1::Cancel,
                ],
                cwd_roots: vec!["/".into()],
                max_timeout_ms: 0,
                max_output_bytes: MAX_OUTPUT_BYTES,
                cancel_on_revocation: true,
                reauthorizes_revision: None,
                require_request_digest: false,
            },
        }
    };
    crate::messaging::provisioning::validate(
        &host.registration_grant,
        identity(&local.root.public_key_hex())?,
        identity(&prepared.node_id)?,
        None,
    )
    .map_err(|error| failure("authorization_record", stages, error))?;
    // Every deployment restarts the host with a fresh 7-day credential; the
    // Windows host has no credential-reload watcher.
    host.expires_at = now()? + LIFETIME;
    if host.diagnostic_complete {
        host.diagnostic_request = uuid::Uuid::new_v4().to_string();
        host.diagnostic_job = None;
        host.diagnostic_complete = false;
    }
    // Save before configure so the diagnostic request id survives an
    // interruption between configuration and verification.
    save(&host_path, &serde_json::to_vec(&host)?)
        .map_err(|error| failure("authorization_record", stages, error.into()))?;

    let credential = issue_credential(
        local.root.as_bytes(),
        &prepared.node_id,
        &local.audience,
        now()?,
        host.expires_at,
        None,
    )?;
    // The payload carries only public trust values, the host's own enrollment
    // chain and the root-signed registration grant.
    let request = WindowsConfigure {
        root: local.root.public_key_hex(),
        namespace: hex::encode(
            ax_runtime::sdk::NamespaceSecret::from_bytes(*local.namespace)
                .id()
                .to_bytes(),
        ),
        audience: local.audience.clone(),
        credential,
        registration_grant: host.registration_grant.clone(),
        bind_address: "0.0.0.0:0".into(),
        disable_relays: false,
        disable_discovery: false,
    };
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(&request)?);
    progress
        .stage(
            "Writing the private host configuration",
            remote(
                &args.connection,
                binary,
                "configure-runner",
                Some(payload.as_slice()),
            ),
        )
        .await
        .map_err(|error| failure("host_configuration", stages, error))?;

    let started: Value = progress
        .stage(
            "Starting the Windows host",
            remote(&args.connection, binary, "start-host", None),
        )
        .await
        .map_err(|error| failure("host_startup", stages, error))?;
    if started["registered"] != true
        || started["state"] != "Running"
        || started["restarted"] != true
    {
        let reason = started["reason"]
            .as_str()
            .filter(|reason| !reason.is_empty())
            .unwrap_or("the ax-host task did not restart");
        return Err(startup_failure(
            stages,
            format!("the Windows host did not restart: {reason}"),
            started,
        ));
    }

    let startup = progress
        .stage(
            "Waiting for the Windows host to report readiness",
            await_startup(&args.connection, &prepared, &host, stages),
        )
        .await?;

    let verification = verify_on(
        ctx, &prepared, &startup, &mut host, &host_path, origin, stages,
    );
    let mut runner = progress
        .stage(
            "Authorizing and verifying remote execution",
            super::publish(&local, &startup.address, &journal_dir, verification),
        )
        .await
        .map_err(|error| ensure_stage(error, "authorization", stages))?;
    progress
        .stage(
            "Registering the runner with the local broker",
            super::adopt(ctx, &prepared.node_id),
        )
        .await
        .map_err(|error| ensure_stage(error, "authorization", stages))?;
    runner["name"] = json!(alias);
    Ok(runner)
}
