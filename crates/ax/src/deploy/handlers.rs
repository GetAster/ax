//! Deployment orchestration and the owner-side command handlers.

use super::{
    DeployCommand, SshArgs, Stages, artifact, bootstrap, connectivity, progress, provision,
    services,
    ssh::{Probe, install_command, marker, probe, protocol, sftp, sftp_batch, ssh, ssh_error},
    views::{Deployment, deployment_failure_hint},
};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use serde::Serialize;
use serde_json::{Value, json};

/// Configure afterwards, so nothing would migrate the retained ticket and
/// the check must receive no deploy mode (install.sh appends `--deploy`
/// only on `configure = true`).
pub(super) fn configure_follows_the_switch(args: &SshArgs) -> bool {
    !args.install_only
}

/// Validate a saved runner name: 1..128 bytes without control characters.
/// The Unix bootstrap, the Windows bootstrap and the Windows report all use
/// this one rule.
pub(crate) fn validate_runner_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(Error::usage(
            "runner name must be 1..128 bytes without control characters",
        ));
    }
    Ok(())
}

/// The saved runner name for a deployment: the explicit `--name`, or the SSH
/// destination, checked by [`validate_runner_name`]. The only caller is the
/// deployment-alias helper, which shares its `cfg(unix)` gate.
#[cfg(unix)]
fn runner_alias(name: Option<&str>, destination: &str) -> Result<String> {
    let alias = name.unwrap_or(destination).to_owned();
    validate_runner_name(&alias)?;
    Ok(alias)
}

/// The refusal for a saved runner name that already points at another node
/// identity. Both deployment platforms refuse before writing host
/// configuration, so a deploy never silently repoints an alias.
pub(super) fn saved_runner_alias_conflict(
    settings: Option<&aster_config::Profile>,
    alias: &str,
    node_id: &str,
) -> Option<String> {
    settings
        .and_then(|settings| settings.exec_nodes.get(alias))
        .filter(|id| *id != node_id)
        .map(|id| {
            format!(
                "saved runner name '{alias}' points to another identity ({id}); choose a different --name, rename the saved node with `ax admin nodes rename {alias} NEW_NAME`, or retire it with `ax admin nodes remove {alias}` if its machine is gone"
            )
        })
}

/// Compare the prepared runner record with the SSH-destination pin, then save
/// the pin. A destination whose retained identity or account binding changed
/// is refused rather than silently replaced.
pub(super) fn check_and_save_runner_pin<T: Serialize>(
    pin: &std::path::Path,
    prepared: &T,
) -> Result<()> {
    let encoded = serde_json::to_vec(prepared)?;
    if pin.exists() {
        let stored: Value = serde_json::from_slice(&crate::files::read_bounded(pin, 65536, true)?)?;
        let prepared = serde_json::to_value(prepared)?;
        if stored != prepared {
            let error = Error::new(
                ErrorKind::Denied,
                "SSH destination changed runner identity or account binding; refusing to replace its pin",
            );
            // A new identity at the destination: the pinned one is a node
            // the owner can retire, which drops the pin.
            return Err(match stored["node_id"].as_str() {
                Some(pinned) if stored["node_id"] != prepared["node_id"] => error.with_hint(format!(
                    "the destination is pinned to runner {pinned}; if that installation is gone, retire it with `ax admin nodes remove {pinned}` and deploy again"
                )),
                _ => error,
            });
        }
    }
    crate::platform::private::save_private(pin, &encoded).map_err(Into::into)
}

/// What a Unix deployment checks before it writes host configuration: the
/// saved name must not name another identity, and the SSH destination's pin
/// must bind the same runner record, which is then saved. `bootstrap` is the
/// profile's `deploy-bootstrap/<profile>` directory.
pub(crate) fn claim_runner_destination<T: Serialize>(
    settings: Option<&aster_config::Profile>,
    bootstrap: &std::path::Path,
    alias: &str,
    destination: &str,
    node_id: &str,
    prepared: &T,
) -> Result<()> {
    if let Some(message) = saved_runner_alias_conflict(settings, alias, node_id) {
        return Err(Error::new(ErrorKind::Denied, message));
    }
    use sha2::{Digest, Sha256};
    let pin = bootstrap.join("ssh-pins").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(destination.as_bytes()))
    ));
    check_and_save_runner_pin(&pin, prepared)
}

/// Whether `profile` deployed `node` as a runner: a deployment saves the
/// runner's journal under `deploy-bootstrap/<profile>/hosts` (Unix) or
/// `windows-hosts`, and its target defaults in the profile.
pub(crate) fn deployed_runner(
    home: &std::path::Path,
    profile: &str,
    settings: Option<&aster_config::Profile>,
    node: &str,
) -> bool {
    let bootstrap = home.join("deploy-bootstrap").join(profile);
    ["hosts", "windows-hosts"].into_iter().any(|journals| {
        bootstrap
            .join(journals)
            .join(format!("{node}.json"))
            .is_file()
    }) || settings.is_some_and(|settings| settings.exec_runner_defaults.contains_key(node))
}

/// The owner-side state [`forget_runner`] removed.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct Forgotten {
    /// Saved names that resolved to the node.
    pub names: Vec<String>,
    /// SSH-destination pins that bound a destination to the node.
    pub ssh_pins: usize,
    /// Whether the node's `ax exec run` target defaults were saved.
    pub runner_defaults: bool,
    /// Whether the node's direct addresses were saved.
    pub direct_addresses: bool,
}

/// Drop the owner's saved state that binds `node`: every saved name for it,
/// its target defaults and direct addresses, and the SSH-destination pins that
/// name it. A later deployment to the same destination, under the same name,
/// then accepts a new identity there ([`saved_runner_alias_conflict`],
/// [`check_and_save_runner_pin`]), and the node drops out of the runners the
/// broker and promotion use as policy replicas.
///
/// The pins go first and the profile entries last, in one configuration
/// write, so a run that stops part way still resolves the name it was given. The deployment journals and observer grant
/// stay: they record what the root published for this identity, are keyed by
/// it, and are what a redeployment of the same identity after `ax enroll
/// reauthorize` must find unchanged.
pub(crate) fn forget_runner(
    home: &std::path::Path,
    profile: &str,
    node: &str,
) -> Result<Forgotten> {
    let mut forgotten = Forgotten::default();
    let pins = home.join("deploy-bootstrap").join(profile).join("ssh-pins");
    if pins.is_dir() {
        for entry in std::fs::read_dir(&pins)? {
            let path = entry?.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let pin: Value = serde_json::from_slice(&crate::files::read_bounded(
                &path, 65536, true,
            )?)
            .map_err(|error| {
                Error::usage(format!("SSH pin {} is unreadable: {error}", path.display()))
            })?;
            if pin["node_id"].as_str() == Some(node) {
                std::fs::remove_file(&path)?;
                forgotten.ssh_pins += 1;
            }
        }
    }
    aster_config::update(home, |cfg| -> Result<()> {
        let Some(settings) = cfg.profiles.get_mut(profile) else {
            return Ok(());
        };
        forgotten.names = settings
            .exec_nodes
            .iter()
            .filter(|(_, id)| id.as_str() == node)
            .map(|(name, _)| name.clone())
            .collect();
        settings.exec_nodes.retain(|_, id| id != node);
        forgotten.runner_defaults = settings.exec_runner_defaults.remove(node).is_some();
        forgotten.direct_addresses = settings.exec_direct_addresses.remove(node).is_some();
        Ok(())
    })?;
    Ok(forgotten)
}

/// Whether a retained platform journal still binds the same prepared runner
/// record and the same grant issuer/caller. The Unix host journal and the
/// Windows host journal are different structs; this is the binding rule they
/// share.
pub(super) fn journal_binding_matches<A: Serialize, B: Serialize>(
    stored: &A,
    prepared: &B,
    issuer: &str,
    caller: &str,
    expected_issuer: &str,
    expected_caller: &str,
) -> bool {
    let (Ok(stored), Ok(prepared)) = (serde_json::to_value(stored), serde_json::to_value(prepared))
    else {
        return false;
    };
    stored == prepared && issuer == expected_issuer && caller == expected_caller
}

/// The saved runner name for a Windows deployment: the explicit `--name`, or
/// the SSH destination, with the same constraints the Unix bootstrap applies.
#[cfg(unix)]
fn windows_runner_alias(name: Option<&str>, destination: &str) -> Result<String> {
    runner_alias(name, destination)
}

/// The report's runner object, built from the authenticated verification
/// result: the root-signed grant was published and the `cmd.exe` diagnostic
/// produced its exact output. A readiness record never reaches this function,
/// so a saved name always names a host that answered through Exec.
#[cfg(unix)]
pub(super) fn windows_runner_fields(
    name: Option<&str>,
    destination: &str,
    verified: &Value,
) -> Result<Value> {
    let alias = windows_runner_alias(name, destination)?;
    let node = verified["node"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::usage("Windows verification has no node identity"))?;
    aster_exec::policy::parse_node_id(node)
        .ok_or_else(|| Error::usage("Windows verification has an invalid node identity"))?;
    let target = verified["target"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::usage("Windows verification has no target identity"))?;
    let account = verified["account"].as_str().unwrap_or_default();
    let default_cwd = verified["default_cwd"]
        .as_str()
        .filter(|value| !value.is_empty());
    let direct_addresses = verified["direct_addresses"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(json!({
        "kind": "windows-host",
        "name": alias,
        "node": node,
        "target": target,
        "account": account,
        "provider": verified["provider"],
        "default_cwd": default_cwd,
        "direct_addresses": direct_addresses,
        // Publication honesty: the retained grant's revision and whether this
        // deployment issued a new grant or reused the host journal's one.
        "authorization": verified
            .get("authorization")
            .cloned()
            .unwrap_or(Value::Null),
    }))
}

/// Save the Windows runner alias and, when the host reported a usable default
/// directory, its `ax exec run` defaults. Conflicts are refused exactly like
/// the Unix bootstrap so a deploy never silently repoints a saved name.
#[cfg(unix)]
pub(super) fn save_windows_runner(ctx: &Ctx, runner: &Value) -> Result<()> {
    let alias = runner["name"]
        .as_str()
        .ok_or_else(|| Error::usage("Windows runner name is missing"))?;
    let node = runner["node"]
        .as_str()
        .ok_or_else(|| Error::usage("Windows runner node identity is missing"))?;
    let target = runner["target"]
        .as_str()
        .ok_or_else(|| Error::usage("Windows runner target is missing"))?;
    let account = runner["account"].as_str().unwrap_or_default();
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    if cfg
        .profiles
        .get(&profile)
        .and_then(|settings| settings.exec_nodes.get(alias))
        .is_some_and(|id| id != node)
    {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "saved runner name '{alias}' points to another identity; refusing to replace it"
            ),
        ));
    }
    let default_cwd = runner["default_cwd"].as_str();
    let direct_addresses = runner["direct_addresses"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    aster_config::update(&ctx.home, |cfg| -> Result<()> {
        // A fresh client profile may not exist yet. Saving the name creates it
        // rather than failing a successful deployment.
        let settings = cfg.profiles.entry(profile.clone()).or_default();
        if settings.exec_nodes.get(alias).is_some_and(|id| id != node) {
            return Err(Error::new(
                ErrorKind::Denied,
                "runner alias changed during deployment",
            ));
        }
        settings.exec_nodes.insert(alias.into(), node.into());
        if let Some(cwd) = default_cwd {
            settings.exec_runner_defaults.insert(
                node.into(),
                aster_config::ExecRunnerDefaults {
                    target: target.into(),
                    cwd: cwd.into(),
                    account: account.into(),
                },
            );
        }
        // The deployment learned the host's direct addresses from its routing
        // record. Persist them so a later `ax exec run --node` can dial the
        // host when discovery is disabled or the relay is unreachable.
        settings
            .exec_direct_addresses
            .insert(node.into(), direct_addresses);
        Ok(())
    })
}

/// Apply an authenticated Windows verification result to the deployment
/// report and save the runner alias/defaults.
///
/// The authenticated diagnostic already succeeded, so a local bookkeeping
/// failure (a conflicting saved name, an unusable identity record) must not
/// turn the whole deployment into "remote outcome unverified" with no report.
/// It becomes a named next step instead; the verification and `exec_ready`
/// result still reach the caller.
#[cfg(unix)]
pub(super) fn apply_verified_windows_runner(
    ctx: &Ctx,
    name: Option<&str>,
    destination: &str,
    verified: &Value,
    report: &mut Deployment,
) {
    report.exec_ready = true;
    let runner = match windows_runner_fields(name, destination, verified) {
        Ok(runner) => runner,
        Err(error) => {
            report.runner = None;
            report.next_steps = vec![format!(
                "The Windows authenticated diagnostic passed, but its runner identity record could not be used: {}. Inspect the host verification result and redeploy.",
                error.message()
            )];
            return;
        }
    };
    let save_error = save_windows_runner(ctx, &runner).err();
    let alias = runner["name"].as_str().unwrap_or("<name>");
    let node = runner["node"].as_str().unwrap_or("<node>");
    let target = runner["target"].as_str().unwrap_or("<target>");
    // Only a saved alias may appear in the command. If the name was not
    // saved (for example it belongs to another identity), name the verified
    // node and make the target/cwd explicit so the command cannot reach the
    // old host through the stale alias.
    let alias_saved = save_error.is_none();
    report.next_steps = vec![if alias_saved && runner["default_cwd"].as_str().is_some() {
        format!(
            "Native Windows execution is verified for node {node}. Submit with ax exec run --node {alias} -- <command>; the open profile runs with the host account's OS permissions and is not a sandbox."
        )
    } else {
        format!(
            "Native Windows execution is verified for node {node}. Submit with ax exec run --node {node} --target {target} --cwd 'C:\\path' -- <command>; the open profile runs with the host account's OS permissions and is not a sandbox."
        )
    }];
    if let Some(error) = save_error {
        report.next_steps.insert(
            0,
            format!(
                "Native Windows execution is verified for node {node}, but the runner name/defaults were not saved: {}. Choose another --name or save it with ax exec alias.",
                error.message()
            ),
        );
    }
    report.runner = Some(runner);
}

/// A non-Unix owner cannot run the authenticated provisioning tail: the local
/// Exec client broker that submits and observes the verification diagnostic is
/// Unix-only.
///
/// The refusal is deliberately independent of the remote host OS. Scoping it
/// to a Windows *target* let a Windows owner deploy to a Linux host: the
/// deployment mutated the host and then failed at authenticated verification,
/// leaving a host claimed by a root the supported journey cannot use.
/// `--plan` and `--install-only` need no broker and stay available everywhere.
///
/// `owner_is_unix` is a parameter rather than a `cfg!` read inside so the rule
/// is exercised by tests running on a Unix owner machine.
pub(super) fn owner_refusal(
    owner_is_unix: bool,
    _platform: &Probe,
    plan: bool,
    install_only: bool,
) -> Option<Error> {
    if owner_is_unix || plan || install_only {
        return None;
    }
    Some(
        Error::usage(
            "this deployment requires a Unix owner machine: the Exec client broker is Unix-only. Use --plan or --install-only from Windows, or run the deployment from a Linux or macOS owner machine",
        )
        .with_hint(
            "the runner host needs no local setup from the owner; the owner broker submits the authenticated diagnostic and saves the runner name",
        ),
    )
}

pub(super) fn validate_destination(destination: &str) -> Result<()> {
    if destination.is_empty()
        || destination.starts_with('-')
        || destination
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::usage(
            "expected an SSH destination or host alias without whitespace or control characters",
        ));
    }
    Ok(())
}

pub(crate) async fn run(
    ctx: &Ctx,
    command: DeployCommand,
    origin: &crate::OriginArgs,
) -> Result<()> {
    match command {
        DeployCommand::PrepareRunner {
            marker,
            run_as,
            user,
        } => {
            provision::run(
                ctx,
                &marker,
                provision::Action::Prepare(run_as.unwrap_or_default()),
                user,
            )
            .await
        }
        DeployCommand::ConfigureRunner { marker, user } => {
            provision::run(ctx, &marker, provision::Action::Configure, user).await
        }
        DeployCommand::StartHost { marker, user } => {
            provision::run(ctx, &marker, provision::Action::Start, user).await
        }
        DeployCommand::RunnerAddress { marker, user } => {
            provision::run(ctx, &marker, provision::Action::Address, user).await
        }
        DeployCommand::List { all } => crate::operations::list(ctx, all, origin),
        DeployCommand::Bundle { out } => {
            let manifest = artifact::pack(&out)?;
            ctx.emit_value(
                &json!({"manifest": manifest, "source": "this executable", "signed": false}),
            )
        }
        DeployCommand::InstalledReport(args) => {
            if !args.marker.starts_with("AX_DEPLOY_")
                || !args
                    .marker
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(Error::usage("invalid deployment marker"));
            }
            let service = if args.check_only {
                Value::Null
            } else {
                match services::register(args.system, args.replace).await {
                    Ok(service) => service,
                    Err(error) => {
                        json!({"registered": false, "boot_enabled": false, "error": error.to_json()["error"]})
                    }
                }
            };
            // The SSH user's harnesses get the skill of the version just
            // installed. A system install runs as root, whose harness folders
            // are not the agents'.
            let skill = if args.check_only || args.system {
                Value::Null
            } else {
                serde_json::to_value(crate::messaging::harness::skill::place(
                    &crate::messaging::v1::adapters::AdapterEnvironment::from_env(),
                    None,
                ))?
            };
            ctx.print(&format!("{}{}", args.marker, json!({"installed": true, "changed": args.changed, "launcher": args.launcher, "binary": args.binary, "sha256": args.sha256, "version": crate::VERSION, "backup": args.backup, "service": service, "skill": skill, "runner_bootstrap_protocol":5})))
        }
        DeployCommand::Ssh(args) => {
            let progress = progress::Progress::new(ctx, args.quiet);
            let origin = origin.capture("cli")?;
            let id = crate::operations::begin(
                ctx,
                &args.connection.destination,
                args.system,
                args.plan,
                origin.clone(),
            )?;
            let result = async {
                let mut report = deploy_ssh(ctx, &args, &progress).await?;
                if matches!(report.platform.os.as_str(), "linux" | "macos") && !args.plan && !args.install_only {
                    let runner = bootstrap::provision(ctx, &args, &report, &origin, &progress).await
                        .map_err(connectivity::after_install)?;
                    report.exec_ready = true;
                    report.stages = Stages::all();
                    report.runner = Some(runner);
                    if let Some(service)=report.installation.as_mut().and_then(|installed|installed.get_mut("service")).and_then(Value::as_object_mut) {
                        service.insert("configured".into(),json!(true));
                        service.insert("provisioned".into(),json!(true));
                        service.insert("note".into(),json!("Runner provisioned and authenticated diagnostic passed; a changed issuer delegation restarts the API while job units remain separate."));
                    }
                    report.next_steps = vec!["Use ax exec run with the saved runner name; enrollment credentials have a finite expiry shown in runner metadata.".into()];
                }
                // The owner-side provisioning needs the local Unix Exec broker
                // (authenticated verification runs through it). A non-Unix
                // owner is refused inside `deploy_ssh` before any host work;
                // this second check is the provisioning backstop if that early
                // refusal is ever moved. It applies to every remote OS: a
                // Windows owner deploying to Linux would otherwise mutate the
                // host and fail only at authenticated verification.
                if let Some(error) = owner_refusal(
                    cfg!(unix),
                    &report.platform,
                    args.plan,
                    args.install_only,
                ) {
                    return Err(error);
                }
                #[cfg(unix)]
                if report.platform.os == "windows" && !args.plan && !args.install_only {
                    let mut stages = report.stages;
                    let runner = bootstrap::windows::provision(
                        ctx,
                        &args,
                        &report,
                        &origin,
                        &progress,
                        &mut stages,
                    )
                    .await
                    .map_err(connectivity::after_install)?;
                    report.stages = stages;
                    apply_verified_windows_runner(
                        ctx,
                        args.name.as_deref(),
                        &args.connection.destination,
                        &runner,
                        &mut report,
                    );
                    if let Some(service) = report
                        .installation
                        .as_mut()
                        .and_then(|installed| installed.get_mut("service"))
                        .and_then(Value::as_object_mut)
                    {
                        service.insert("configured".into(), json!(true));
                        service.insert("provisioned".into(), json!(true));
                        service.insert("note".into(), json!("The deploy-managed host configuration, enrolled peer transport and root-signed Exec grant are provisioned; the authenticated Exec diagnostic passed."));
                    }
                }
                Ok::<_, Error>(report)
            }.await.map(|mut report| {
                report.operation_id = Some(id.clone());
                report.origin = Some(origin);
                report
            });
            let outcome = match &result {
                Ok(report) => serde_json::to_value(report).map_err(Error::from),
                Err(error) => Err(Error::new(
                    error.kind(),
                    "deployment failed; remote outcome unverified",
                )
                .with_details(error.details().cloned().unwrap_or(Value::Null))),
            };
            crate::operations::finish(ctx, &id, &outcome)?;
            let report = result.map_err(|error| {
                let hint = deployment_failure_hint(&error, &id);
                error.with_hint(hint)
            })?;
            ctx.emit(&report)
        }
    }
}

async fn deploy_ssh(
    ctx: &Ctx,
    args: &SshArgs,
    progress: &progress::Progress,
) -> Result<Deployment> {
    validate_destination(&args.connection.destination)?;
    if args.connection.port == Some(0) {
        return Err(Error::usage("SSH port must be positive"));
    }
    let platform = progress
        .stage(
            "Connecting over SSH and checking the host",
            probe(&args.connection),
        )
        .await?;
    // The Exec client broker that performs authenticated verification is
    // Unix-only. Refuse a non-Unix owner here — before artifact resolution,
    // transfer or any remote mutation — regardless of the remote host OS,
    // while keeping -plan and -install-only useful from a Windows machine.
    if let Some(error) = owner_refusal(cfg!(unix), &platform, args.plan, args.install_only) {
        return Err(error);
    }
    if args.system && (platform.os != "linux" || !platform.systemd || !platform.cgroup_v2) {
        return Err(Error::usage(
            "--system currently requires Linux with systemd and cgroup v2",
        ));
    }
    if platform.os == "linux"
        && !args.plan
        && !args.install_only
        && (!platform.systemd || !platform.cgroup_v2)
    {
        return Err(Error::usage(
            "Linux execution requires systemd and cgroup v2; use --install-only to transfer the CLI without a runner",
        ));
    }
    let selection = progress
        .stage(
            "Checking the deployment binary (downloading a signed release if needed)",
            artifact::resolve(&ctx.home, &platform, args.bundle.as_deref()),
        )
        .await;
    let (artifact, unavailable) = match selection {
        Ok(a) => (Some(a), None),
        Err(error) if args.plan => (None, Some(error.message().to_owned())),
        Err(error) => return Err(error),
    };
    let mut report = Deployment {
        operation_id: None,
        origin: None,
        destination: args.connection.destination.clone(),
        scope: if args.system {
            "system".into()
        } else {
            "user".into()
        },
        platform: platform.clone(),
        plan: args.plan,
        artifact_available: artifact.is_some(),
        version: artifact.as_ref().map(|a| a.version.clone()),
        sha256: artifact.as_ref().map(|a| a.sha256.clone()),
        installation: None,
        exec_ready: false,
        stages: Stages::default(),
        runner: None,
        next_steps: vec![
            "Installation only; configure a supported execution backend before starting jobs."
                .into(),
        ],
    };
    if args.plan && platform.os == "windows" && !args.install_only {
        report.next_steps = vec![
            "Plan only, no remote files changed. A full deployment would: generate or reuse the Windows node identity; write the private host configuration and enrolled peer transport; register, restart and verify the ax-host task; publish the root-signed Exec grant; and prove execution with an authenticated cmd.exe diagnostic. exec_ready is set only after that diagnostic."
                .into(),
        ];
    }
    if args.plan && matches!(platform.os.as_str(), "linux" | "macos") && !args.install_only {
        report.next_steps = vec![if platform.os == "macos" {
            "Configure a launchd runner as the SSH user, authorize this caller and verify a job. Jobs inherit the account's OS privileges; startup is registered for user login.".into()
        } else if args.system {
            "Provision the service account/helper, authorize this caller and verify a job. Root SSH logins need a non-root --run-as account.".into()
        } else {
            "Configure the SSH user's runner without a root helper, authorize this caller and verify a job. Boot startup requires a working user manager and lingering.".into()
        }];
    }
    if let Some(reason) = unavailable {
        report.next_steps.insert(0, reason);
    }
    if args.connection.wsl_dispatcher && !args.install_only {
        report.next_steps.push("WSL availability after SSH disconnect requires the Windows-side scripts/wsl-runner.ps1 keepalive task; it starts at user logon, not before logon.".into());
    }
    if !args.plan {
        let artifact = artifact.expect("non-plan artifact selection succeeds");
        let token = marker();
        let command = install_command(
            &platform,
            &artifact,
            &token,
            args.replace,
            args.system,
            configure_follows_the_switch(args),
        )?;
        let reply = progress
            .stage("Transferring and installing ax", async {
                if let Some(transfer) = &command.transfer {
                    let created = ssh(&args.connection, &transfer.create, None).await?;
                    if created.code != Some(0) {
                        return Err(ssh_error(&created));
                    }
                    let batch = sftp_batch(&artifact.file, &transfer.destination)?;
                    let sent = sftp(&args.connection, batch.path()).await?;
                    if sent.code != Some(0) {
                        return Err(ssh_error(&sent));
                    }
                }
                // On Windows the artifact arrives through the staged transfer;
                // everywhere else it is streamed after the installer script.
                let payload = command
                    .transfer
                    .is_none()
                    .then_some(artifact.file.as_path());
                let reply = ssh(
                    &args.connection,
                    &command.command,
                    Some((payload, &command.prefix)),
                )
                .await?;
                if reply.code != Some(0) {
                    return Err(ssh_error(&reply));
                }
                Ok::<_, Error>(reply)
            })
            .await?;
        let installed = protocol(&reply.stdout, &token)?;
        if installed["sha256"] != artifact.sha256
            || installed["version"] != artifact.version
            || installed["installed"] != true
        {
            return Err(Error::new(
                ErrorKind::Failure,
                "remote installation result does not match the selected artifact; rerun to reconcile",
            ));
        }
        report.next_steps.insert(
            0,
            format!(
                "Add the launcher directory to PATH if needed: {}",
                installed["launcher"].as_str().unwrap_or_default()
            ),
        );
        report.installation = Some(installed);
        report.stages.installation = true;
        // Authenticated provisioning and verification for Windows happen in
        // the caller after this function returns; a readiness record alone
        // never sets exec_ready.
    }
    Ok(report)
}
