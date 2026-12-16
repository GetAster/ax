//! `ax messaging reset` — the v1 explicit reset as one node-side command.
//!
//! The pre-v1 (experimental) messaging line is replaced by an explicit
//! operational reset, never a silent data migration (see the v1 technical
//! plan): stop the service, archive the old store without deleting it, and
//! re-initialize the messaging section to the current shape. Every piece of
//! the new section is node-local — paths, the OS principal, the retained
//! registration grant — so the owner machine is not required. The command is
//! reconcile-gated: it refuses while exec jobs are running, the one case the
//! plan reserves for human judgment.
//!
//! The pre-v1 discovery record cannot parse as the current record (it names
//! `registration_uid`, and the current shape rejects unknown fields), so it
//! is copied into the archive and rewritten in place — never simply removed,
//! because its absence is what the reset guards against.
//!
//! The command doubles as the recovery path for an interrupted reset:
//! rerunning it on an already-current configuration repairs the discovery
//! record and starts a stopped service, so every crash window in the
//! transition is reachable by rerunning one command.

#[cfg(unix)]
use std::path::{Path, PathBuf};

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use clap::Subcommand;
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use serde_json::{Value, json};

#[cfg(unix)]
use crate::messaging::keys::PublicKey;
#[cfg(unix)]
use crate::messaging::provisioning::{self, Discovery, MessagingConfig};
#[cfg(unix)]
use crate::platform::principal::PlatformPrincipal;
#[cfg(unix)]
use aster_cli_kit::out::{Report, Styler};

/// launchd label prefix `macos_runtime` gives exec jobs.
#[cfg(target_os = "macos")]
const JOB_LABEL: &str = "dev.getaster.ax.job.";

/// launchd label of the host service itself.
#[cfg(target_os = "macos")]
const HOST_LABEL: &str = "dev.getaster.ax.host";

#[derive(Debug, Subcommand)]
pub(crate) enum MessagingCommand {
    /// Reset this node's messaging configuration to the current line
    ///
    /// Executes the sanctioned pre-v1 transition on the node: refuses while
    /// exec jobs are running, stops the service, archives the old store
    /// (never deletes) and re-initializes messaging in place. The retained
    /// registration grant is reused, so the owner machine is not required.
    /// Rerunning it after a completed or interrupted reset repairs the
    /// remaining state instead of resetting again.
    Reset,
}

pub(crate) async fn run(ctx: &Ctx, command: MessagingCommand) -> Result<()> {
    match command {
        MessagingCommand::Reset => reset(ctx).await,
    }
}

/// The command exists on Windows so the legacy-config refusal's reset
/// guidance resolves there too, but the reset itself is the unix transition
/// path; the redeploy is the pre-v1 Windows reset (the named follow-up).
#[cfg(not(unix))]
async fn reset(ctx: &Ctx) -> Result<()> {
    let _ = ctx;
    Err(Error::new(
        ErrorKind::Unavailable,
        "`ax messaging reset` is not available on Windows; reset the host's messaging state by redeploying it (`ax undeploy ssh --purge`, then `ax deploy ssh`)",
    ))
}

#[cfg(unix)]
async fn reset(ctx: &Ctx) -> Result<()> {
    let config_path = deployed_config()?;
    let system = system_scope(&config_path);
    // The system configuration is group-readable to the API account, not a
    // private file of the caller; the 0600 check applies in user scope.
    let raw: Value =
        serde_json::from_slice(&crate::files::read_bounded(&config_path, 65536, !system)?)
            .map_err(|error| {
                Error::usage(format!(
                    "{} is not valid JSON: {error}",
                    config_path.display()
                ))
            })?;
    match classify_section(&raw, &config_path)? {
        Section::UpToDate(config) => recover(ctx, &config, &config_path, system).await,
        Section::Legacy(section) => {
            validate_paths(&section)?;
            reconcile(&raw, &config_path)?;
            let restart_hint = restart_hint(&config_path);
            if let Err(error) = stop_service(&config_path).await {
                return Err(Error::new(
                    error.kind(),
                    format!(
                        "{error}\nNo change was made; if the service is down, bring it back with {restart_hint}"
                    ),
                ));
            }
            if let Err(error) = assert_receiver_gone(receiver_socket(&section)?) {
                return Err(Error::new(
                    error.kind(),
                    format!(
                        "{error}\nNo change was made; the store was not moved. Bring the service back with {restart_hint}"
                    ),
                ));
            }
            match finish(raw, &section, &config_path).await {
                Ok(report) => ctx.emit(&report),
                Err(error) => Err(Error::new(
                    error.kind(),
                    format!(
                        "{error}\nThe ax service was stopped during the reset; restart it with {restart_hint}"
                    ),
                )),
            }
        }
    }
}

/// The deployed configuration path this node's host service reads. Deploy
/// provisioning writes `/etc/ax/server.json` in system scope and
/// `~/.config/ax/server.json` in user scope.
#[cfg(unix)]
fn deployed_config() -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if Path::new("/etc/ax/server.json").exists() {
        return Ok(Path::new("/etc/ax/server.json").to_path_buf());
    }
    let home = std::env::var_os("HOME")
        .ok_or_else(|| Error::usage("HOME is not set; cannot locate the deployed configuration"))?;
    Ok(Path::new(&home).join(".config/ax/server.json"))
}

/// Whether the deployed configuration is the system-scope one. Only Linux
/// has a system scope today; macOS runs the host service per user.
#[cfg(unix)]
fn system_scope(config_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        config_path == Path::new("/etc/ax/server.json")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = config_path;
        false
    }
}

#[cfg(unix)]
#[derive(Debug)]
enum Section {
    UpToDate(MessagingConfig),
    Legacy(Value),
}

/// A section that already parses as the current shape is up to date; the
/// pre-v1 shape (keyed on the removed `registration_uid` field) is the reset
/// case; anything else is corrupt and needs inspection, never a guess.
#[cfg(unix)]
fn classify_section(raw: &Value, config_path: &Path) -> Result<Section> {
    let section = raw.get("messaging").cloned().ok_or_else(|| {
        Error::usage(format!(
            "{} has no messaging section; deploy configures it from the owner machine",
            config_path.display()
        ))
    })?;
    if let Ok(config) = serde_json::from_value::<MessagingConfig>(section.clone()) {
        return Ok(Section::UpToDate(config));
    }
    if provisioning::is_legacy_messaging_section(&section) {
        return Ok(Section::Legacy(section));
    }
    let parse = serde_json::from_value::<MessagingConfig>(section)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    Err(Error::usage(format!(
        "the messaging section of {} is neither the current shape nor a pre-v1 section ({parse}); inspect it before resetting",
        config_path.display()
    )))
}

/// Refuse paths the transition cannot handle safely before anything moves:
/// relative paths cannot be archived reliably, and a symlinked store or
/// socket would archive the link while the real file (possibly outside the
/// state directory) stays live.
#[cfg(unix)]
fn validate_paths(section: &Value) -> Result<()> {
    for name in [
        "grant_file",
        "inbox",
        "registration_socket",
        "discovery_file",
    ] {
        let value = section
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| Error::usage(format!("the pre-v1 messaging section has no {name}")))?;
        if !Path::new(value).is_absolute() {
            return Err(Error::usage(format!(
                "the pre-v1 messaging {name} path {value:?} is relative; make it absolute before resetting"
            )));
        }
    }
    let inbox = path_value(section, "inbox")?;
    let socket = path_value(section, "registration_socket")?;
    for candidate in [
        inbox.clone(),
        PathBuf::from(format!("{}-wal", inbox.display())),
        PathBuf::from(format!("{}.lock", inbox.display())),
        socket,
    ] {
        if std::fs::symlink_metadata(&candidate)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(Error::usage(format!(
                "{} is a symbolic link; move the real store into place before resetting",
                candidate.display()
            )));
        }
    }
    Ok(())
}

/// A string path from the pre-v1 section.
#[cfg(unix)]
fn path_value(section: &Value, name: &str) -> Result<PathBuf> {
    section
        .get(name)
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| Error::usage(format!("the pre-v1 messaging section has no {name}")))
}

/// Refuse while exec jobs exist: that is the one case the reset plan
/// reserves for human judgment. The check is exact where the local account
/// owns the job backend (user-mode Linux, macOS), and the privileged-helper
/// case runs the host's own census as the API account.
#[cfg(unix)]
fn reconcile(raw: &Value, config_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = config_path;
        macos_reconcile(raw)
    }
    #[cfg(target_os = "linux")]
    linux_reconcile(raw, config_path)
}

/// Jobs run through launchd on macOS; any loaded job service blocks the
/// reset. Conservative by design: a loaded-but-exited job is still job state
/// the plan reserves for human judgment.
#[cfg(target_os = "macos")]
fn macos_reconcile(raw: &Value) -> Result<()> {
    let _ = raw;
    let output = std::process::Command::new("/bin/launchctl")
        .arg("list")
        .output()
        .map_err(|error| {
            Error::new(
                ErrorKind::Failure,
                format!("cannot query launchctl: {error}"),
            )
        })?;
    if !output.status.success() {
        return Err(Error::new(
            ErrorKind::Failure,
            format!(
                "cannot query launchctl: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    if String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.contains(JOB_LABEL))
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "exec jobs are still loaded on this node; let them finish (or reconcile them from the owner machine) and rerun",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_reconcile(raw: &Value, config_path: &Path) -> Result<()> {
    let state = raw
        .get("state_directory")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::usage("the deployed configuration has no state_directory"))?;
    if let Some(supervisor) = raw.get("user_supervisor").and_then(Value::as_str) {
        let limits = raw
            .get("resource_limits")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| Error::usage(format!("invalid resource_limits: {error}")))?
            .unwrap_or(aster_exec::contract::ResourceLimitsV1 {
                cpu_millis_per_second: None,
                memory_bytes: None,
                processes: None,
                file_bytes: None,
            });
        let backend = aster_exec::linux_helper::UserBackend::open_with_sudo_policy(
            Path::new(state).join("jobs"),
            PathBuf::from(supervisor),
            limits,
            raw.get("allow_sudo")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )
        .map_err(|error| {
            Error::new(
                ErrorKind::Failure,
                format!("cannot inspect the local job backend: {error}"),
            )
        })?;
        let response = backend
            .call(aster_exec::linux_helper::HelperRequestV1::Enumerate)
            .map_err(|error| {
                Error::new(
                    ErrorKind::Failure,
                    format!("cannot query the local job backend: {error}"),
                )
            })?;
        return jobs_response(&response);
    }
    // System deployments: the privileged helper answers only its service
    // account, so the reset asks it as that account through the host's own
    // hidden census command. The account is the fixed service account, not
    // `ceiling.account_alias` (the execution account cannot read the helper
    // socket).
    if crate::platform::euid() == 0 {
        let output = exec_enumerate(config_path)?;
        if !output.status.success() {
            return Err(Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot inspect this node's exec jobs: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let (active, complete) = parse_enumerate_output(&output.stdout)?;
        return jobs_check(active, complete);
    }
    Err(Error::new(
        ErrorKind::Denied,
        "this node's exec jobs are managed by the privileged helper; run the reset as root (`sudo ax messaging reset`) so they can be checked",
    ))
}

/// Run this binary's hidden job census as the service account. The helper
/// (which checks its peer's uid) answers only that account;
/// `std::env::home_dir` derives the child's home from the switched euid, so
/// no environment is inherited. `runuser` is resolved to an absolute path
/// from the parent's PATH before the child environment is cleared. The wait
/// is bounded: a hung helper must not hang the reset.
#[cfg(target_os = "linux")]
fn exec_enumerate(config_path: &Path) -> Result<std::process::Output> {
    let exe = std::env::current_exe().map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot locate this binary: {error}"),
        )
    })?;
    let mut census = std::process::Command::new(command_on_path("runuser")?);
    census
        .args(["-u", crate::SERVICE_ACCOUNT, "--"])
        .arg(&exe)
        .args(["internal", "exec-enumerate", "--config"])
        .arg(config_path)
        .env_clear();
    output_with_deadline(census).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!(
                "cannot run the job inspection as {}: {error}",
                crate::SERVICE_ACCOUNT
            ),
        )
    })
}

/// `Command::output` with a bounded wait. The census must not hang the reset:
/// after the deadline the child is killed, reaped and its partial output
/// returned as the timeout error. The child runs in its own process group —
/// the census itself is a grandchild under `runuser` — so the deadline kills
/// the whole group: killing `runuser` alone would leave a hung census holding
/// the output pipes and the reaping wait would still block.
#[cfg(target_os = "linux")]
fn output_with_deadline(
    mut command: std::process::Command,
) -> std::io::Result<std::process::Output> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    command.process_group(0);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if std::time::Instant::now() >= deadline {
            // The whole group: runuser plus the census grandchild that would
            // otherwise keep the pipes open past the deadline.
            let pgid = child.id() as libc::pid_t;
            // SAFETY: kill takes no pointers. The child was spawned with
            // process_group(0), so its pid is the group id and the group
            // exists until the wait below reaps the leader; a negative
            // pgid can only signal that group, and ESRCH from an
            // already-dead group is benign here.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = child.kill(); // in case the group kill did not reach it
            let _ = child.wait(); // reap before reporting
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the job inspection did not answer within 30 seconds",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Resolve a command to an absolute path from the parent environment, for
/// spawning with a cleared child environment. The candidate is canonicalized:
/// PATH entries may be relative or symlinked, and the spawn must not depend
/// on the child's working directory.
#[cfg(target_os = "linux")]
fn command_on_path(name: &str) -> Result<PathBuf> {
    let paths = std::env::var_os("PATH")
        .ok_or_else(|| Error::usage(format!("cannot resolve {name}: PATH is not set")))?;
    std::env::split_paths(&paths)
        .map(|directory| directory.join(name))
        .filter(|candidate| candidate.is_file())
        .find_map(|candidate| std::fs::canonicalize(candidate).ok())
        .ok_or_else(|| Error::usage(format!("cannot locate {name} on PATH")))
}

/// One JSON line: `{"active":N,"complete":bool}`.
#[cfg(target_os = "linux")]
fn parse_enumerate_output(stdout: &[u8]) -> Result<(usize, bool)> {
    let value: Value = serde_json::from_slice(stdout).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("the job inspection reply is not JSON: {error}"),
        )
    })?;
    let active = value
        .get("active")
        .and_then(Value::as_u64)
        .map(|count| count as usize)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Failure,
                "the job inspection reply has no active job count",
            )
        })?;
    let complete = value
        .get("complete")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Failure,
                "the job inspection reply has no completeness flag",
            )
        })?;
    Ok((active, complete))
}

#[cfg(target_os = "linux")]
fn jobs_response(response: &aster_exec::linux_helper::HelperResponseV1) -> Result<()> {
    match response {
        aster_exec::linux_helper::HelperResponseV1::Jobs { jobs, complete } => {
            jobs_check(jobs.len(), *complete)
        }
        aster_exec::linux_helper::HelperResponseV1::Error(error) => Err(Error::new(
            ErrorKind::Failure,
            format!("the job backend reported: {error}"),
        )),
        _ => Err(Error::new(
            ErrorKind::Failure,
            "the job backend returned an unexpected reply",
        )),
    }
}

/// The reconcile decision, separated so unit tests exercise it without a
/// running helper.
#[cfg(target_os = "linux")]
fn jobs_check(active: usize, complete: bool) -> Result<()> {
    if active == 0 && complete {
        return Ok(());
    }
    if active > 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "{active} exec job(s) are still running on this node; let them finish (or reconcile them from the owner machine) and rerun"
            ),
        ));
    }
    Err(Error::new(
        ErrorKind::Denied,
        "some exec job state on this node could not be read; reconcile jobs from the owner machine and rerun",
    ))
}

#[cfg(unix)]
async fn stop_service(config_path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Verify the unit is this deployment's before stopping it: ax stops
        // exactly the unit deploy installed, never a foreign unit that took
        // the name (the macOS stop verifies the loaded definition for the
        // same reason). `systemctl show` answers a missing unit with exit 0
        // and an empty `FragmentPath=`, so the decision comes from the
        // reported path, not from exit codes or stderr text.
        let show = systemctl(
            system_scope(config_path),
            &["show", "ax.service", "-p", "FragmentPath"],
        )?;
        if !show.status.success() {
            return Err(Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot inspect the ax service: {}",
                    String::from_utf8_lossy(&show.stderr).trim()
                ),
            ));
        }
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        match unit_check(system_scope(config_path), &home, &show.stdout) {
            UnitCheck::StopProceed => {}
            // No unit installed: nothing to stop.
            UnitCheck::NotInstalled => return Ok(()),
            UnitCheck::Foreign(fragment) => {
                return Err(Error::new(
                    ErrorKind::Denied,
                    format!(
                        "the ax service unit is not this deployment's ({fragment}); inspect it before resetting"
                    ),
                ));
            }
        }
        let output = systemctl(system_scope(config_path), &["stop", "ax.service"])?;
        if !output.status.success() && !stop_tolerable(&output) {
            return Err(Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot stop the ax service: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    crate::deploy::services::macos::stop(config_path).await
}

/// What `systemctl show -p FragmentPath` says about the unit before the
/// reset stops it.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum UnitCheck {
    /// The unit file is the deployment's own; stopping may proceed.
    StopProceed,
    /// No unit is installed (an empty `FragmentPath=`); nothing to stop.
    NotInstalled,
    /// A different unit file is loaded under the name; never stop it.
    Foreign(String),
}

/// Classify the reported unit file against the path deploy installed for
/// this scope: the system unit for `/etc/ax/server.json`, the user unit in
/// the caller's home otherwise. Separated from the process so the scope
/// rules have direct unit tests.
#[cfg(target_os = "linux")]
fn unit_check(system: bool, home: &Path, show_stdout: &[u8]) -> UnitCheck {
    let expected = if system {
        PathBuf::from("/etc/systemd/system/ax.service")
    } else {
        home.join(".config/systemd/user/ax.service")
    };
    let reported = String::from_utf8_lossy(show_stdout);
    let fragment = reported
        .lines()
        .find_map(|line| line.strip_prefix("FragmentPath="))
        .unwrap_or("")
        .trim();
    if fragment.is_empty() {
        return UnitCheck::NotInstalled;
    }
    if Path::new(fragment) == expected {
        return UnitCheck::StopProceed;
    }
    UnitCheck::Foreign(fragment.to_owned())
}

#[cfg(unix)]
async fn start_service(config_path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let output = systemctl(system_scope(config_path), &["start", "ax.service"])?;
        if !output.status.success() {
            return Err(Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot start the ax service: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        // Restart semantics also cover a service that stayed loaded despite
        // the bootout; the definition is verified before any action.
        crate::deploy::services::macos::start(config_path, true).await
    }
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum ServiceState {
    Active,
    Stopped,
    NotInstalled,
    Unknown,
}

#[cfg(unix)]
impl std::fmt::Display for ServiceState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            ServiceState::Active => "active",
            ServiceState::Stopped => "stopped",
            ServiceState::NotInstalled => "not installed",
            ServiceState::Unknown => "unknown",
        })
    }
}

#[cfg(unix)]
fn service_state(config_path: &Path) -> ServiceState {
    #[cfg(target_os = "linux")]
    {
        // `is-active` exits 0 (active), 3 (not running) and 4 (no such unit).
        match systemctl(system_scope(config_path), &["is-active", "ax.service"]) {
            Ok(output) if output.status.success() => ServiceState::Active,
            Ok(output) if output.status.code() == Some(3) => ServiceState::Stopped,
            Ok(output) if output.status.code() == Some(4) => ServiceState::NotInstalled,
            _ => ServiceState::Unknown,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = config_path;
        let uid = crate::platform::euid();
        let output = std::process::Command::new("/bin/launchctl")
            .args(["print", &format!("user/{uid}/{HOST_LABEL}")])
            .output();
        match output {
            Ok(output) if output.status.success() => ServiceState::Active,
            Ok(_) => {
                let plist = Path::new(&std::env::var_os("HOME").unwrap_or_default())
                    .join("Library/LaunchAgents")
                    .join(format!("{HOST_LABEL}.plist"));
                if plist.exists() {
                    ServiceState::Stopped
                } else {
                    ServiceState::NotInstalled
                }
            }
            Err(_) => ServiceState::Unknown,
        }
    }
}

/// The command an operator runs to bring the service back after a reset that
/// failed partway.
#[cfg(unix)]
fn restart_hint(config_path: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        let scope = if system_scope(config_path) {
            ""
        } else {
            "--user "
        };
        format!("`systemctl {scope}start ax.service`")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = config_path;
        // The reset's own start path (and its rerun recovery) restarts the
        // launchd host service; restarting the CLI broker does not.
        "rerunning `ax messaging reset`".into()
    }
}

/// The command an operator runs to see why the service is not reporting
/// active after the reset started it.
#[cfg(unix)]
fn status_hint(config_path: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        let scope = if system_scope(config_path) {
            ""
        } else {
            "--user "
        };
        format!("`systemctl {scope}status ax.service`")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = config_path;
        format!("`launchctl print user/$(id -u)/{HOST_LABEL}`")
    }
}

/// `systemctl --user` needs the user bus even outside a login session; deploy
/// provisioning sets the same runtime directory.
#[cfg(target_os = "linux")]
fn systemctl(system: bool, args: &[&str]) -> Result<std::process::Output> {
    let mut command = std::process::Command::new("systemctl");
    if !system {
        command.arg("--user");
    }
    command
        .args(args)
        .env(
            "XDG_RUNTIME_DIR",
            format!("/run/user/{}", crate::platform::euid()),
        )
        .output()
        .map_err(|error| Error::new(ErrorKind::Failure, format!("cannot run systemctl: {error}")))
}

/// `systemctl stop` on a unit that is not loaded exits 5; that is not an
/// error for the reset (the service is already stopped). Any other failure
/// is refused, because stopping must have succeeded before the store moves.
#[cfg(target_os = "linux")]
fn stop_tolerable(output: &std::process::Output) -> bool {
    output.status.code() == Some(5)
}

/// A live listener on the registration socket means a receiver is still
/// running despite the service stop; proceed only once the endpoint is gone
/// (or unreachable), so old and new receivers never overlap.
#[cfg(unix)]
fn assert_receiver_gone(socket: &Path) -> Result<()> {
    if let Ok(stream) = std::os::unix::net::UnixStream::connect(socket) {
        drop(stream);
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "a messaging receiver is still answering on {}; stop it before the reset continues",
                socket.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn receiver_socket(section: &Value) -> Result<&Path> {
    section
        .get("registration_socket")
        .and_then(Value::as_str)
        .map(Path::new)
        .ok_or_else(|| Error::usage("the pre-v1 messaging section has no registration_socket"))
}

/// Archive the pre-v1 store into a timestamped directory next to the inbox:
/// the inbox (plus wal and lock) and the stale registration socket move in
/// whole; the discovery record and `server.json` are copied, because both
/// stay live through the reset (the record is rewritten in place, the
/// configuration is replaced). The registration grant is retained in place.
/// Nothing is deleted.
#[cfg(unix)]
fn archive_legacy_store(section: &Value, config_path: &Path) -> Result<(PathBuf, u64)> {
    let discovery = path_value(section, "discovery_file")?;
    let inbox = path_value(section, "inbox")?;
    let socket = path_value(section, "registration_socket")?;
    let base = inbox
        .parent()
        .ok_or_else(|| Error::usage("the messaging inbox path has no parent directory"))?;
    // A retry in the same second as an earlier attempt shares a timestamp;
    // disambiguate rather than overwrite anything that already exists.
    let stamp = utc_timestamp()?;
    let mut archive = None;
    for suffix in 0..4u32 {
        let name = if suffix == 0 {
            format!("archive-pre-v1-{stamp}")
        } else {
            format!("archive-pre-v1-{stamp}-{suffix}")
        };
        let candidate = base.join(name);
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                archive = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(Error::new(
                    ErrorKind::Failure,
                    format!("cannot create the archive directory: {error}"),
                ));
            }
        }
    }
    let archive = archive.ok_or_else(|| {
        Error::new(
            ErrorKind::Failure,
            "cannot create a fresh archive directory next to the inbox",
        )
    })?;
    let mut bytes = 0u64;
    let mut entries = vec![inbox.clone(), socket];
    entries.push(PathBuf::from(format!("{}-wal", inbox.display())));
    entries.push(PathBuf::from(format!("{}.lock", inbox.display())));
    for candidate in &entries {
        bytes += move_into(&archive, candidate)?;
    }
    bytes += copy_into(&archive, &discovery)?;
    bytes += copy_into(&archive, config_path)?;
    Ok((archive, bytes))
}

/// Move a file into the archive, tolerating an absent candidate and a
/// cross-device archive directory (copy then remove; still never a delete).
#[cfg(unix)]
fn move_into(archive: &Path, candidate: &Path) -> Result<u64> {
    let name = candidate
        .file_name()
        .ok_or_else(|| Error::usage(format!("{} has no file name", candidate.display())))?;
    let meta = match std::fs::symlink_metadata(candidate) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(Error::new(
                ErrorKind::Failure,
                format!("cannot inspect {}: {error}", candidate.display()),
            ));
        }
    };
    if let Err(error) = std::fs::rename(candidate, archive.join(name)) {
        if error.raw_os_error() != Some(libc::EXDEV) {
            return Err(Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot move {} into the archive: {error}",
                    candidate.display()
                ),
            ));
        }
        std::fs::copy(candidate, archive.join(name)).map_err(|copy| {
            Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot copy {} into the archive: {copy}",
                    candidate.display()
                ),
            )
        })?;
        std::fs::remove_file(candidate).map_err(|remove| {
            Error::new(
                ErrorKind::Failure,
                format!(
                    "cannot finish moving {} into the archive: {remove}",
                    candidate.display()
                ),
            )
        })?;
    }
    Ok(meta.len())
}

/// Copy a file into the archive without removing the original.
#[cfg(unix)]
fn copy_into(archive: &Path, source: &Path) -> Result<u64> {
    let name = source
        .file_name()
        .ok_or_else(|| Error::usage(format!("{} has no file name", source.display())))?;
    std::fs::copy(source, archive.join(name)).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot copy {} into the archive: {error}", source.display()),
        )
    })
}

/// Rewrite the section to the current shape: keep the retained grant and the
/// old paths, replace the legacy `registration_uid` with the principal it
/// named. The result must parse as the new shape before it is written.
#[cfg(unix)]
fn rewritten_section(section: &Value, principal: &PlatformPrincipal) -> Result<Value> {
    let rewritten = json!({
        "grant_file": path_value(section, "grant_file")?,
        "inbox": path_value(section, "inbox")?,
        "registration_socket": path_value(section, "registration_socket")?,
        "registration_principal": principal,
        "discovery_file": path_value(section, "discovery_file")?,
    });
    serde_json::from_value::<MessagingConfig>(rewritten.clone()).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("internal error: the rewritten messaging section does not parse: {error}"),
        )
    })?;
    Ok(rewritten)
}

/// The principal the pre-v1 section already named: the legacy
/// `registration_uid` with its primary gid from the account database. Never
/// the caller's identity, and never a uid that no longer resolves — a
/// deleted account is a node the operator must inspect.
#[cfg(unix)]
fn principal_for(section: &Value) -> Result<PlatformPrincipal> {
    let uid = section
        .get("registration_uid")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::usage("the pre-v1 messaging section has no registration_uid"))?;
    let uid = u32::try_from(uid)
        .map_err(|_| Error::usage("the pre-v1 registration_uid is out of range"))?;
    let gid = gid_for_uid(uid)?;
    Ok(PlatformPrincipal::unix(uid, gid).for_storage())
}

#[cfg(unix)]
fn gid_for_uid(uid: u32) -> Result<u32> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0u8; 16_384];
    let mut result = std::ptr::null_mut();
    // SAFETY: the entry, buffer and result out-parameters are valid for
    // the call; the buffer stays alive until the returned pointer is
    // consumed below, and result is checked before any field is read.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return Err(Error::usage(format!(
            "the pre-v1 registration account uid {uid} no longer exists on this host; recreate the account or correct the configuration before resetting"
        )));
    }
    // SAFETY: rc == 0 and result is non-null were checked above, so the
    // pointer names the fully populated passwd entry written by
    // getpwuid_r.
    Ok(unsafe { (*result).pw_gid })
}

#[cfg(unix)]
fn principal_uid(principal: &PlatformPrincipal) -> Result<u32> {
    match principal {
        PlatformPrincipal::Unix { uid, .. } => Ok(*uid),
        _ => Err(Error::usage(
            "the configuration names a non-Unix registration principal",
        )),
    }
}

/// Archive, rewrite and restart — after the service is stopped, so old and
/// new receivers never overlap. Every legacy record is parsed before the
/// first mutation: a failure here leaves the node exactly as it was.
#[cfg(unix)]
async fn finish(mut raw: Value, section: &Value, config_path: &Path) -> Result<ResetReport> {
    let system = system_scope(config_path);
    let discovery_path = path_value(section, "discovery_file")?;
    let legacy = legacy_discovery_record(&discovery_path, system)?;
    let principal = principal_for(section)?;
    let (archive, bytes) = archive_legacy_store(section, config_path)?;
    raw["messaging"] = rewritten_section(section, &principal)?;
    write_config(config_path, &raw, system)?;
    write_discovery(&discovery_path, &legacy.to_current(&principal), system)?;
    start_service(config_path).await.map_err(|error| {
        Error::new(
            error.kind(),
            format!(
                "the messaging section was reset and the old store archived, but the service failed to start: {error}"
            ),
        )
    })?;
    let state = service_state(config_path);
    let mut service = state.to_string();
    if state != ServiceState::Active {
        service.push_str(&format!(
            "; the service was started but is not reporting active — check {}",
            status_hint(config_path)
        ));
    }
    Ok(ResetReport {
        action: "reset".into(),
        archive: Some(archive.display().to_string()),
        archived_bytes: Some(bytes),
        discovery: Some("rewritten".into()),
        service,
    })
}

/// An already-current section is the recovery path: an interrupted reset (or
/// an update preflight that needs the record refreshed) reruns here. The
/// discovery record is repaired in place and a stopped service is started,
/// so every crash window of the transition is reachable by rerunning.
#[cfg(unix)]
async fn recover(
    ctx: &Ctx,
    config: &MessagingConfig,
    config_path: &Path,
    system: bool,
) -> Result<()> {
    let rewritten = ensure_discovery_current(
        &config.discovery_file,
        &config.registration_principal,
        system,
    )?;
    let mut service = service_state(config_path);
    let mut note = String::new();
    if service == ServiceState::Stopped {
        start_service(config_path).await.map_err(|error| {
            Error::new(
                error.kind(),
                format!(
                    "the messaging configuration is current, but the service failed to start: {error}"
                ),
            )
        })?;
        service = service_state(config_path);
        if service != ServiceState::Active {
            note = format!(
                "; the service was started but is not reporting active — check {}",
                status_hint(config_path)
            );
        }
    }
    ctx.emit(&ResetReport {
        action: "up to date".into(),
        archive: None,
        archived_bytes: None,
        discovery: rewritten.then(|| "rewritten".into()),
        service: format!("{service}{note}"),
    })
}

/// The pre-v1 discovery record (`registration_uid`, no principal) cannot
/// parse as the current shape, so the reset parses it as its own shape and
/// rewrites it in place.
#[cfg(unix)]
#[derive(Deserialize, Serialize)]
struct LegacyDiscoveryRecord {
    version: u32,
    root: PublicKey,
    node: PublicKey,
    registration_socket: PathBuf,
    registration_uid: u32,
}

#[cfg(unix)]
impl LegacyDiscoveryRecord {
    fn to_current(&self, principal: &PlatformPrincipal) -> Discovery {
        Discovery {
            version: provisioning::DISCOVERY_VERSION,
            root: self.root,
            node: self.node,
            registration_socket: self.registration_socket.clone(),
            registration_principal: principal.clone(),
            pipe_secret: String::new(),
        }
    }
}

#[cfg(unix)]
fn legacy_discovery_record(path: &Path, system: bool) -> Result<LegacyDiscoveryRecord> {
    let bytes = crate::files::read_bounded(path, 65536, !system).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!(
                "cannot read the pre-v1 discovery record {}: {error}",
                path.display()
            ),
        )
    })?;
    let record: LegacyDiscoveryRecord = serde_json::from_slice(&bytes).map_err(|error| {
        Error::usage(format!(
            "the pre-v1 discovery record {} cannot be read: {error}",
            path.display()
        ))
    })?;
    if record.version != 1 {
        return Err(Error::usage(format!(
            "the pre-v1 discovery record {} has unsupported version {}; inspect it before resetting",
            path.display(),
            record.version
        )));
    }
    Ok(record)
}

/// Make the live discovery record current. A current record is kept as-is;
/// a pre-v1 record is rewritten in place (its account must match the
/// configured principal — never guessed); anything else needs inspection.
#[cfg(unix)]
fn ensure_discovery_current(
    path: &Path,
    principal: &PlatformPrincipal,
    system: bool,
) -> Result<bool> {
    let bytes = crate::files::read_bounded(path, 65536, !system).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!(
                "cannot read the discovery record {}: {error}",
                path.display()
            ),
        )
    })?;
    if let Ok(record) = serde_json::from_slice::<Discovery>(&bytes) {
        record.ensure_supported_version()?;
        return Ok(false);
    }
    let legacy: LegacyDiscoveryRecord = serde_json::from_slice(&bytes).map_err(|error| {
        Error::usage(format!(
            "{} is neither the current discovery record nor a pre-v1 one ({error}); inspect it before resetting",
            path.display()
        ))
    })?;
    let uid = principal_uid(principal)?;
    if legacy.registration_uid != uid {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "the pre-v1 discovery record {} names account {} but the configuration names {uid}; inspect it before resetting",
                path.display(),
                legacy.registration_uid
            ),
        ));
    }
    write_discovery(path, &legacy.to_current(principal), system)?;
    Ok(true)
}

#[cfg(unix)]
fn write_discovery(path: &Path, record: &Discovery, system: bool) -> Result<()> {
    let bytes = serde_json::to_vec(record)
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
    if system {
        save_root_owned(path, &bytes)
    } else {
        crate::platform::private::save_private(path, &bytes).map_err(Into::into)
    }
}

#[cfg(unix)]
fn write_config(path: &Path, raw: &Value, system: bool) -> Result<()> {
    let bytes = serde_json::to_vec(raw)
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
    if system {
        save_root_owned(path, &bytes)
    } else {
        crate::platform::private::save_private(path, &bytes).map_err(Into::into)
    }
}

/// Atomic root-owned save mirroring [`crate::platform::private::save_private`]
/// for system scope, where the owner is uid 0 rather than the caller: stage
/// next to the target, sync, and rename over, preserving the deployed file's
/// own uid, gid and mode (provisioning writes root:api_gid 0640 for the
/// configuration and root:api_gid 0644 for the discovery record — only the
/// service account's group can read them). An existing target must already
/// be root-owned without group or other write permission. The mode is set
/// explicitly on the staging file, because a creation mode is masked by the
/// caller's umask and would silently rewrite the deployed file as 0600. The
/// staged file is removed on every failure; only the rename keeps it.
#[cfg(unix)]
fn save_root_owned(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot inspect {}: {error}", path.display()),
        )
    })?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "{} must be root-owned without group or other write permission",
                path.display()
            ),
        ));
    }
    let (uid, gid, mode) = (meta.uid(), meta.gid(), meta.mode() & 0o7777);
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    // Remove the staged file on every failure path; after a successful rename
    // the path no longer exists, so the guard's removal is a harmless no-op.
    let _guard = StagedTemp(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|error| {
            Error::new(
                ErrorKind::Failure,
                format!("cannot stage {}: {error}", temp.display()),
            )
        })?;
    file.write_all(bytes).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot stage {}: {error}", temp.display()),
        )
    })?;
    file.sync_all().map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot stage {}: {error}", temp.display()),
        )
    })?;
    drop(file);
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode)).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!(
                "cannot set the deployed mode on {}: {error}",
                temp.display()
            ),
        )
    })?;
    chown(&temp, uid, gid)?;
    std::fs::rename(&temp, path).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot replace {}: {error}", path.display()),
        )
    })?;
    std::fs::File::open(
        path.parent()
            .ok_or_else(|| Error::usage("the configuration path has no parent directory"))?,
    )
    .and_then(|directory| directory.sync_all())
    .map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("cannot sync {}: {error}", path.display()),
        )
    })
}

/// Removes the staged root-owned file unless the rename replaced the target
/// (after which the path no longer exists and the removal is a no-op).
#[cfg(unix)]
struct StagedTemp<'a>(&'a Path);

#[cfg(unix)]
impl Drop for StagedTemp<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

#[cfg(unix)]
fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
    // SAFETY: the path CString is live for the call and chown takes the
    // numeric ids by value; it cannot fail memory-safely, and the error
    // path reports the OS error.
    let rc = unsafe { libc::chown(path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(Error::new(
            ErrorKind::Failure,
            format!(
                "cannot set ownership on {}: {}",
                path.to_string_lossy(),
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Serialize)]
struct ResetReport {
    action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<String>,
    service: String,
}

#[cfg(unix)]
impl Report for ResetReport {
    fn human(&self, _: Styler) -> String {
        let mut text = match self.action.as_str() {
            "reset" => format!(
                "Messaging reset complete.\nThe pre-v1 store was archived to {} ({} bytes; retained, not migrated).",
                self.archive.as_deref().unwrap_or("an archive directory"),
                self.archived_bytes.unwrap_or_default(),
            ),
            _ => "Messaging configuration is already on the current line; nothing to reset.".into(),
        };
        if self.discovery.is_some() {
            text.push_str("\nThe discovery record was rewritten to the current shape.");
        }
        text.push_str(&format!("\nService state: {}", self.service));
        text
    }
}

/// UTC timestamp `YYYYMMDDTHHMMSSZ` from the system clock. ax carries no date
/// library; the civil date comes from Howard Hinnant's days-from-epoch
/// algorithm.
#[cfg(unix)]
fn utc_timestamp() -> Result<String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?
        .as_secs();
    let (year, month, day) = civil_from_days((secs / 86400) as i64);
    let time_of_day = secs % 86400;
    Ok(format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        time_of_day / 3600,
        (time_of_day % 3600) / 60,
        time_of_day % 60
    ))
}

#[cfg(unix)]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}
