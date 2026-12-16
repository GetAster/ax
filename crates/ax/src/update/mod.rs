//! Signed release checks and explicit self-update. Running services are not restarted.

mod install;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod workspace_state;

#[cfg(unix)]
use std::time::Duration;

use crate::release_feed::{BASE, CURRENT, cache, latest, net, release};
use aster_cli_kit::out::{Report, Styler};
use aster_cli_kit::{Ctx, Result};
use clap::Args;
use serde::Serialize;

const CONTAINER_NOTE: &str =
    "This ax runs in a container; the update is lost when the container is recreated.";

#[derive(Debug, Args)]
pub(crate) struct UpdateArgs {
    /// Check availability without installing
    #[arg(long)]
    check: bool,
    /// Use this HTTPS base URL for the signed release feed.
    #[arg(long, hide = true, value_name = "HTTPS_URL", value_parser = update_server_url)]
    update_server: Option<String>,
}

fn update_server_url(value: &str) -> std::result::Result<String, &'static str> {
    const INVALID: &str =
        "expected an HTTPS feed base URL without credentials, a query, or a fragment";
    let url = reqwest::Url::parse(value).map_err(|_| INVALID)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(INVALID);
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[derive(Serialize)]
struct UpdateReport {
    current_version: String,
    latest_version: String,
    update_available: bool,
    installed: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    next_step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    restart: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_cleanup_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_note: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skill: Option<Vec<crate::messaging::harness::skill::SkillOutcome>>,
}

impl Report for UpdateReport {
    fn human(&self, _: Styler) -> String {
        let mut text = if self.installed {
            let mut text = format!(
                "Updated ax to {}.\nRunning daemons keep their current version. {}",
                self.latest_version, self.next_step
            );
            if let Some(error) = &self.cache_cleanup_error {
                text.push_str(&format!("\nPost-update cleanup failed: {error}"));
            }
            text
        } else if self.update_available {
            format!(
                "ax {} is available (installed: {}).\n{}",
                self.latest_version, self.current_version, self.next_step
            )
        } else {
            format!("ax {} is up to date.", self.current_version)
        };
        for outcome in self.skill.iter().flatten() {
            text.push('\n');
            text.push_str(&outcome.description());
        }
        if let Some(note) = self.container_note {
            text.push('\n');
            text.push_str(note);
        }
        text
    }
}

pub(crate) async fn run(ctx: &Ctx, args: UpdateArgs, origin: &crate::OriginArgs) -> Result<()> {
    // No signed Windows release is published and update has no bundle
    // flag, so there is nothing to check or install here. Deploy is the
    // only path that changes a Windows installation's version. The cfg!
    // form (rather than a cfg'd block) keeps the rest of the function
    // reachable on Windows, so the clippy unreachable-code gate stays quiet.
    if cfg!(target_os = "windows") {
        return Err(anyhow::anyhow!(
            "ax has no self-update on Windows; redeploy with `ax deploy` to change versions"
        )
        .into());
    }
    // Refuse separately managed layouts before spending time downloading a release.
    let base = args.update_server.as_deref().unwrap_or(BASE);
    let (layout, next_step) = match install::Layout::current() {
        Ok(layout) => {
            let hint = if args.update_server.is_some() {
                "Repeat this command without `--check` to install it."
            } else {
                "Run `ax update` to install it."
            };
            (Some(layout), hint.to_owned())
        }
        Err(error) if args.check => (None, error.to_string()),
        Err(error) => return Err(error.into()),
    };
    let release = latest(base).await?;
    let available = release::Version::parse(&release.version)? > release::Version::parse(CURRENT)?;
    // `next_step` instructs the caller to install or restart; when nothing
    // is available it must stay empty instead of promising an install.
    let mut report = UpdateReport {
        current_version: CURRENT.into(),
        latest_version: release.version.clone(),
        update_available: available,
        installed: false,
        next_step: if available { next_step } else { String::new() },
        restart: None,
        cache_cleanup_error: None,
        container_note: install::in_container().then_some(CONTAINER_NOTE),
        skill: None,
    };
    if !args.check
        && available
        && let Some(layout) = layout
    {
        release.check_platform()?;
        let stage = layout.stage()?;
        let archive = stage.path().join("release.tar.gz");
        let client = net::client()?;
        if !ctx.structured() {
            ctx.print(&format!("Downloading ax {}…", release.version))?;
        }
        net::download(
            &client,
            &format!("{base}/{}/{}", release.version, release.artifact.file),
            &archive,
            release.artifact.size,
        )
        .await?;
        if !ctx.structured() {
            ctx.print("Verifying the downloaded release…")?;
        }
        let unpacked = stage.path().join("unpacked");
        let release_copy = release.clone();
        let unpack_path = unpacked.clone();
        tokio::task::spawn_blocking(move || release_copy.unpack(&archive, &unpack_path)).await??;
        install::check_binary(&unpacked.join("ax"), &release.version).await?;
        report.cache_cleanup_error = activate(
            &layout,
            &unpacked,
            &release.artifact.binary_sha256,
            &release.version,
            ctx,
            origin,
        )?;
        report.installed = true;
        report.skill = place_skill(layout.installed_binary(), layout.system_scope());
        let (restart_command, restart_target) = layout.restart_hint();
        report.restart = Some(restart_command);
        report.next_step =
            format!("Restart the {restart_target} when ready with `{restart_command}`.");
    }
    ctx.emit(&report)
}

fn activate(
    layout: &install::Layout,
    unpacked: &std::path::Path,
    digest: &str,
    version: &str,
    ctx: &Ctx,
    origin: &crate::OriginArgs,
) -> anyhow::Result<Option<String>> {
    // The incoming binary must be able to start with this node's existing
    // configuration. The launcher is switched only after that load succeeds,
    // so a refused update leaves the current version installed and active.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(config) = layout.config_path().filter(|config| config.exists()) {
        #[cfg(target_os = "linux")]
        if config == std::path::Path::new("/etc/ax/server.json") {
            // The check runs the incoming binary as the service account; the
            // staging tree is created under the caller's umask, and a
            // restrictive root umask would leave it 0700 and un-traversable.
            // install.sh chmods its own staging for the same reason.
            make_check_executable(unpacked)?;
        }
        if let Err(error) = preflight(&unpacked.join("ax"), &config) {
            // Keep the refused release addressable instead of letting the
            // staging directory evaporate: the node-side transition runs this
            // binary, because the installed version predates it. A staging
            // failure must not replace the refusal guidance.
            let kept = match layout.stage_release(unpacked, digest) {
                Ok(kept) => kept,
                Err(stage_error) => {
                    anyhow::bail!(
                        "{error}\nThe downloaded release could not be kept ({}); the current version remains installed and active.",
                        stage_error
                    )
                }
            };
            let tail = if error
                .downcast_ref::<ConfigurationRefusal>()
                .is_some_and(|refusal| refusal.needs_messaging_reset)
            {
                format!(
                    "The downloaded release is kept at {}; complete the transition on the node with `'{}' messaging reset`, then run `ax update` again.",
                    kept.display(),
                    kept.display()
                )
            } else {
                format!(
                    "The downloaded release is kept at {}; the current version remains installed and active.",
                    kept.display()
                )
            };
            anyhow::bail!("{error}\n{tail}");
        }
    }
    let host_target = release::host_target()?;
    let deployment = layout.activate(unpacked, digest)?;
    if let Some(update) = deployment
        && let Err(error) = record_deployment_update(ctx, &update, version, origin)
    {
        // Activation is complete; journaling must not turn it into a failure.
        tracing::warn!(target: "ax::update", %error,
            "Could not record the SSH deployment update in the local journal");
    }
    // Activation is already complete: a cleanup error must not report an installation failure.
    let mut errors = Vec::new();
    if let Err(error) = cache::clear_other_platforms(&ctx.home, host_target) {
        errors.push(error.to_string());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Err(error) = workspace_state::cleanup(&ctx.home, layout.config_path().as_deref()) {
        errors.push(format!("obsolete workspace metadata: {error}"));
    }
    Ok((!errors.is_empty()).then(|| errors.join("; ")))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
struct ConfigurationRefusal {
    message: String,
    needs_messaging_reset: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::fmt::Display for ConfigurationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The new ax version cannot run with this node's configuration:\n{}\nUpdate aborted; the current version remains installed and active.",
            self.message
        )
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::error::Error for ConfigurationRefusal {}

/// Run the incoming binary's own configuration check before the launcher
/// switch. The check executes the new binary's host startup load (no sockets,
/// no services), so its verdict is the new version's own compatibility
/// oracle — no schema knowledge is duplicated into the updater. A failure
/// (including the pre-v1 messaging refusal) aborts the update. System
/// deployments run the check as the deployed service account, because the
/// host load refuses uid 0 and the account is what the host itself uses.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn preflight(binary: &std::path::Path, config: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::{Context, bail};
    use std::io::Read;
    use std::process::Stdio;
    let mut command = check_command(binary, config)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("Run the incoming version's configuration check")?;
    // Drain stderr as it is written: the check prints its refusal there, and
    // an unread pipe fills and deadlocks the child before any timeout.
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("cannot capture the configuration check's stderr"))?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stderr_pipe.read_to_end(&mut bytes);
        (bytes, result)
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if reader.join().is_err() {
                tracing::warn!(target: "ax::update", "configuration-check output reader panicked during timeout cleanup");
            }
            bail!(
                "The incoming version's configuration check timed out; the update was aborted and the current version stays installed."
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let bytes = match reader.join() {
        Ok((bytes, result)) => {
            if let Err(error) = result {
                tracing::warn!(target: "ax::update", %error, "cannot read all configuration-check diagnostics");
            }
            bytes
        }
        Err(_) => {
            tracing::warn!(target: "ax::update", "configuration-check output reader panicked");
            Vec::new()
        }
    };
    if status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&bytes);
    let diagnostic = stderr.lines().rev().find_map(|line| {
        let value: serde_json::Value = serde_json::from_str(line).ok()?;
        let error = value.get("error")?;
        let message = error["message"].as_str()?;
        Some(ConfigurationRefusal {
            message: message.to_owned(),
            needs_messaging_reset: error["details"]["code"].as_str()
                == Some(crate::MESSAGING_RESET_REQUIRED),
        })
    });
    Err(diagnostic
        .unwrap_or_else(|| ConfigurationRefusal {
            message: if stderr.trim().is_empty() {
                status.to_string()
            } else {
                stderr.trim().to_owned()
            },
            needs_messaging_reset: false,
        })
        .into())
}

/// System-scope checks run the incoming binary as the service account
/// (`runuser`), which must traverse the staging directories and execute the
/// binary. The staging tree is created under the caller's umask; a restrictive
/// root umask would otherwise leave it 0700 and the check would fail with
/// EACCES (and the kept release would strand the node-side reset the same
/// way). install.sh chmods its own staging for the same reason.
#[cfg(target_os = "linux")]
fn make_check_executable(unpacked: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    let stage = unpacked
        .parent()
        .ok_or_else(|| anyhow::anyhow!("the staging directory has no parent"))?;
    let binary = unpacked.join("ax");
    for path in [stage, unpacked, binary.as_path()] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).with_context(
            || {
                format!(
                    "make the staged release traversable for the service account ({})",
                    path.display()
                )
            },
        )?;
    }
    Ok(())
}

/// The check command for this node's scope: user-scope deployments run the
/// incoming binary directly, system-scope deployments as the deployed
/// service account through `runuser`. The account is the fixed service
/// account, not `ceiling.account_alias` — the execution account cannot read
/// the deployed configuration.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_command(
    binary: &std::path::Path,
    config: &std::path::Path,
) -> anyhow::Result<std::process::Command> {
    check_command_with(binary, config, command_on_path)
}

/// [`check_command`] with the `runuser` lookup injected. Tests supply a
/// fixed path so the assembled command never depends on the host having
/// `runuser` installed or on its PATH; the resolver must canonicalize like
/// [`command_on_path`] because the child environment is cleared.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_command_with(
    binary: &std::path::Path,
    config: &std::path::Path,
    resolve: impl Fn(&str) -> anyhow::Result<std::path::PathBuf>,
) -> anyhow::Result<std::process::Command> {
    // The system branch — the only resolver user — is linux-only.
    #[cfg(target_os = "macos")]
    let _ = &resolve;
    #[cfg(target_os = "linux")]
    if config == std::path::Path::new("/etc/ax/server.json") {
        // `runuser` must be resolved before the child environment is
        // cleared, or the spawn depends on a default search path.
        let runuser = resolve("runuser")?;
        let mut command = std::process::Command::new(runuser);
        command
            .args(["-u", crate::SERVICE_ACCOUNT, "--"])
            .arg(binary)
            .args(["--format", "json", "internal", "config-check", "--config"])
            .arg(config)
            .env_clear();
        return Ok(command);
    }
    let mut command = std::process::Command::new(binary);
    command
        .args(["--format", "json", "internal", "config-check", "--config"])
        .arg(config)
        .env_clear();
    Ok(command)
}

/// Run the newly installed version's skill placement, so the skill matches
/// the version now selected. It inherits this environment, because placement
/// reads `HOME`, `CLAUDE_CONFIG_DIR` and `CODEX_HOME`. The result is advisory:
/// a failure is logged and never fails the update.
fn place_skill(
    binary: &std::path::Path,
    system: bool,
) -> Option<Vec<crate::messaging::harness::skill::SkillOutcome>> {
    let command = skill_command(binary, system)?;
    match run_skill(command) {
        Ok(outcomes) => Some(outcomes),
        Err(error) => {
            tracing::warn!(target: "ax::update", %error,
                "Could not place the ax agent skill with the installed version");
            None
        }
    }
}

/// The skill placement command, or none for a system-scope deployment: the
/// update runs as root there, and the agents' harness folders belong to other
/// accounts.
fn skill_command(binary: &std::path::Path, system: bool) -> Option<std::process::Command> {
    if system {
        return None;
    }
    let mut command = std::process::Command::new(binary);
    command.args(["internal", "skill", "--format", "json"]);
    Some(command)
}

fn run_skill(
    mut command: std::process::Command,
) -> anyhow::Result<Vec<crate::messaging::harness::skill::SkillOutcome>> {
    use anyhow::{Context, bail};
    use std::io::Read;
    use std::process::Stdio;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start the installed version's skill placement")?;
    // Drain stdout as it is written, so a full pipe cannot stall the child
    // before the deadline.
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("cannot capture the skill placement's output"))?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if reader.join().is_err() {
                tracing::warn!(target: "ax::update", "skill placement output reader panicked during timeout cleanup");
            }
            bail!("the skill placement timed out");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let output = reader
        .join()
        .map_err(|_| anyhow::anyhow!("the skill placement output reader panicked"))?
        .context("read the skill placement's stdout")?;
    if !status.success() {
        bail!("the skill placement exited with {status}");
    }
    serde_json::from_slice(&output).context("read the skill placement's output")
}

/// Resolve a command to an absolute path from the parent environment, for
/// spawning with a cleared child environment. The candidate is canonicalized:
/// PATH entries may be relative or symlinked, and the spawn must not depend
/// on the child's working directory.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_on_path(name: &str) -> anyhow::Result<std::path::PathBuf> {
    let paths = std::env::var_os("PATH")
        .ok_or_else(|| anyhow::anyhow!("cannot resolve {name}: PATH is not set"))?;
    std::env::split_paths(&paths)
        .map(|directory| directory.join(name))
        .filter(|candidate| candidate.is_file())
        .find_map(|candidate| std::fs::canonicalize(candidate).ok())
        .ok_or_else(|| anyhow::anyhow!("cannot locate {name} on PATH"))
}

/// installed-report neither journals nor runs without side effects: its
/// registering mode restarts a changed macOS service, which an update must not
/// do. Record the update directly instead.
fn record_deployment_update(
    ctx: &Ctx,
    update: &install::SshDeployedUpdate,
    version: &str,
    origin: &crate::OriginArgs,
) -> Result<()> {
    let result = serde_json::json!({
        "installed": true,
        "changed": update.changed,
        "launcher": update.launcher,
        "binary": update.binary,
        "sha256": update.digest,
        "version": version,
        "backup": update
            .backup
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default(),
    });
    crate::operations::record_update(
        ctx,
        &deployment_host(),
        update.system,
        origin.capture("cli")?,
        result,
    )
}

fn deployment_host() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::process::Command::new("uname")
                .arg("-n")
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "localhost".into())
}
