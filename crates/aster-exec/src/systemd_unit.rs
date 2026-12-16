//! Fixed systemd transient-unit template used only by the privileged helper.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Prefix of the dedicated service unit for each supervised job.
pub const UNIT_PREFIX: &str = "ax-job-";
/// The fixed systemctl the helper validates and runs.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Derive the exact service unit name from a valid job UUID.
pub fn unit_name(job_id: &str) -> io::Result<String> {
    let uuid = crate::job_id::parse(job_id)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid job UUID"))?;
    Ok(format!("{UNIT_PREFIX}{}.service", uuid.simple()))
}

fn unit_args(job_id: &str, supervisor: &Path, sealed_spec: &Path) -> io::Result<Vec<OsString>> {
    if !supervisor.is_absolute() || !sealed_spec.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unit paths must be absolute",
        ));
    }
    let name = unit_name(job_id)?;
    Ok(vec![
        OsString::from("--quiet"),
        OsString::from(format!("--unit={name}")),
        OsString::from("--property=Type=exec"),
        OsString::from("--property=Delegate=yes"),
        OsString::from("--property=Restart=no"),
        OsString::from("--property=CollectMode=inactive-or-failed"),
        OsString::from("--property=KillMode=control-group"),
        OsString::from("--property=TimeoutStopSec=10s"),
        OsString::from("--property=OOMPolicy=continue"),
        OsString::from("--"),
        supervisor.as_os_str().to_owned(),
        sealed_spec.as_os_str().to_owned(),
    ])
}

/// Create a fixed transient service. The caller must be the root-owned local
/// helper; never pass arguments from a remote request directly to systemd-run.
pub fn create(
    job_id: &str,
    supervisor: &Path,
    sealed_spec: &Path,
    systemd_run: &Path,
) -> io::Result<()> {
    create_in(job_id, supervisor, sealed_spec, systemd_run, false)
}

/// Start a fixed transient service in the chosen systemd manager.
pub fn create_in(
    job_id: &str,
    supervisor: &Path,
    sealed_spec: &Path,
    systemd_run: &Path,
    user: bool,
) -> io::Result<()> {
    if (crate::euid() == 0) == user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unit helper must run as root",
        ));
    }
    if !systemd_run.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd-run path must be absolute",
        ));
    }
    let mut args = unit_args(job_id, supervisor, sealed_spec)?;
    if user {
        args.insert(0, "--user".into());
    }
    match run_bounded(systemd_run, &args, Duration::from_secs(5)) {
        Ok(_) => Ok(()),
        Err(error) => {
            if error.kind() == io::ErrorKind::TimedOut {
                // systemd may still hold the queued start. Cancel it so the
                // supervisor cannot start after this launch reported failure.
                if let Err(stop_error) = stop_in(job_id, user) {
                    eprintln!("cannot cancel timed-out start of job {job_id}: {stop_error}");
                }
            }
            Err(error)
        }
    }
}

/// Stop a job unit, cancelling any queued start.
pub fn stop(job_id: &str) -> io::Result<()> {
    stop_in(job_id, false)
}
fn stop_in(job_id: &str, user: bool) -> io::Result<()> {
    let name = unit_name(job_id)?;
    run_bounded(
        Path::new(SYSTEMCTL),
        &scoped_args(user, vec![OsString::from("stop"), OsString::from(name)]),
        Duration::from_secs(15),
    )
    .map(|_| ())
}

/// Run a fixed command with a cleared environment and a deadline. Returns its
/// standard output (bounded); a failure carries its standard error.
fn run_bounded(program: &Path, args: &[OsString], limit: Duration) -> io::Result<String> {
    let mut command = Command::new(program);
    command.args(args).env_clear();
    if crate::euid() != 0 {
        let runtime = format!("/run/user/{}", crate::euid());
        command.env("XDG_RUNTIME_DIR", &runtime).env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={runtime}/bus"),
        );
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + limit;
    // systemctl usually answers within a few milliseconds. Start polling at
    // 1 ms and double up to 20 ms, so a quick answer is not held for a whole
    // 20 ms interval; a host's first reconcile makes two of these calls for
    // every retained job before it serves RPCs.
    let mut pause = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            let read = |pipe: Option<&mut dyn Read>| {
                let mut text = String::new();
                if let Some(pipe) = pipe {
                    let _ = pipe.take(4096).read_to_string(&mut text);
                }
                text
            };
            let stdout = read(child.stdout.as_mut().map(|p| p as &mut dyn Read));
            if status.success() {
                return Ok(stdout);
            }
            let stderr = read(child.stderr.as_mut().map(|p| p as &mut dyn Read));
            return Err(io::Error::other(format!(
                "{} exited with {status}: {}",
                program.display(),
                stderr.trim()
            )));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{} timed out", program.display()),
            ));
        }
        thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

/// Fail closed while systemd still owns a live or starting supervisor. A dead
/// endpoint alone is never evidence that payload descendants have stopped.
pub fn confirm_stopped(job_id: &str) -> io::Result<()> {
    confirm_stopped_in(job_id, false)
}
/// Confirm the job's unit is inactive or failed in the chosen systemd manager.
pub fn confirm_stopped_in(job_id: &str, user: bool) -> io::Result<()> {
    let name = unit_name(job_id)?;
    let state = run_bounded(
        Path::new(SYSTEMCTL),
        &scoped_args(
            user,
            vec![
                OsString::from("show"),
                OsString::from("--property=ActiveState"),
                OsString::from("--value"),
                OsString::from(name),
            ],
        ),
        Duration::from_secs(2),
    )
    .map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => error,
        _ => io::Error::other("cannot verify supervisor unit state"),
    })?;
    match state.trim() {
        "inactive" | "failed" => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "supervisor unit still active; retry its control endpoint",
        )),
    }
}

fn scoped_args(user: bool, mut args: Vec<OsString>) -> Vec<OsString> {
    if user {
        args.insert(0, "--user".into());
    }
    args
}

/// Compare a service unit name with the exact name derived from the job UUID.
pub fn matches_unit(name: &OsStr, job_id: &str) -> bool {
    unit_name(job_id).is_ok_and(|expected| name == OsStr::new(&expected))
}
