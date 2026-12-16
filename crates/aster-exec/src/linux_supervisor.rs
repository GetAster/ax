//! Per-job Linux supervisor. A systemd transient unit owns this process.

use crate::contract::{
    DEFAULT_CANCEL_GRACE_MS, ExecRequestV1, JobStateV1, JobStatusV1, OUTPUT_DRAIN_GRACE_MS,
    OutputStreamV1, REASON_NONZERO_EXIT, REASON_NORMAL_EXIT, ResourceLimitsV1,
};
use crate::linux_cgroup::{DelegatedJobCgroup, PayloadIdentity};
use crate::linux_wake::Wake;
use crate::spool::Spool;
use crate::state::{JobStore, StoreError};
use crate::unix_millis as now_ms;
pub(crate) use crate::unix_supervisor::terminal_outcome;
use crate::unix_supervisor::{account_environment, drain_output, read_pipe};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

/// Sealed launch inputs read by the Linux job supervisor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorSpecV1 {
    /// Exact execution request admitted by the service.
    pub request: ExecRequestV1,
    /// Initial accepted status and resolved guarantees.
    pub status: JobStatusV1,
    /// Canonical digest binding these inputs to the admitted request.
    pub request_digest: [u8; 32],
    /// Private directory for durable job state and captured output.
    pub job_directory: PathBuf,
    /// Local control endpoint for observing and stopping the job.
    pub control_socket: PathBuf,
    /// API user ID allowed to use the control endpoint.
    pub api_uid: u32,
    /// API group ID associated with the control endpoint.
    pub api_gid: u32,
    /// User ID under which the payload runs.
    pub payload_uid: u32,
    /// Primary group ID under which the payload runs.
    pub payload_gid: u32,
    /// Supplementary groups assigned to the payload.
    pub payload_groups: Vec<u32>,
    /// Whether this payload account may use sudo.
    #[serde(default)]
    pub allow_sudo: bool,
    /// Resource ceilings applied to the payload cgroup.
    pub resource_limits: ResourceLimitsV1,
}

#[derive(Clone, Copy)]
enum StopReason {
    Cancelled,
    TimedOut,
    MemoryLimit,
}

fn terminal_result(stop: Option<StopReason>, successful_exit: bool) -> (JobStateV1, &'static str) {
    match stop {
        Some(StopReason::Cancelled) => (JobStateV1::Cancelled, "cancelled"),
        Some(StopReason::TimedOut) => (JobStateV1::TimedOut, "deadline"),
        Some(StopReason::MemoryLimit) => (JobStateV1::Failed, "memory_limit"),
        None if successful_exit => (JobStateV1::Succeeded, REASON_NORMAL_EXIT),
        None => (JobStateV1::Failed, REASON_NONZERO_EXIT),
    }
}

fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// Record a known launch failure durably and remove the control endpoint.
/// Executable resolution and process spawn both fail before a payload runs, so
/// both leave `Failed` / `launch_error` rather than an uncertain supervision
/// loss that recovery would report as `Lost` / `supervisor_lost`.
fn fail_launch(store: &mut JobStore, control_socket: &Path, error: io::Error) -> io::Error {
    let finished_at = now_ms();
    let mut status = store.state().status.clone();
    status.state = JobStateV1::Failed;
    status.finished_at_ms = Some(finished_at);
    status.reason_code = Some("launch_error".into());
    let outcome = match terminal_outcome(&status) {
        Ok(outcome) => outcome,
        Err(record) => return record,
    };
    match store.transition(
        JobStateV1::Failed,
        finished_at,
        None,
        None,
        status.reason_code.clone(),
        Some(outcome),
    ) {
        Ok(()) => {
            let _ = fs::remove_file(control_socket);
            error
        }
        Err(record) => other(record),
    }
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    // SAFETY: libc::ucred is a plain integer struct with no invalid bit
    // patterns; the kernel overwrites it through getsockopt below.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials is a valid, initialized ucred outliving the
    // call and len carries its size; SO_PEERCRED writes at most a ucred,
    // and the reported length is validated by peer_credential_error.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    crate::peer_credential_error(result, len, std::mem::size_of::<libc::ucred>())?;
    Ok(credentials.uid)
}

fn handle_control(
    mut stream: UnixStream,
    store: &JobStore,
    spool: &mut Spool,
    cgroup: &DelegatedJobCgroup,
    stop: &mut Option<(StopReason, Instant)>,
) -> io::Result<()> {
    // Only the root helper talks to supervisors.
    if peer_uid(&stream)? != crate::euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control peer is not the Exec helper",
        ));
    }
    let request = crate::local_control::read_request(&mut stream)?;
    let response = crate::unix_supervisor::dispatch(
        request,
        store,
        spool,
        || cgroup.payload_empty(),
        |grace| {
            if stop.is_none() {
                cgroup.signal_payload(libc::SIGTERM)?;
                *stop = Some((
                    StopReason::Cancelled,
                    Instant::now() + Duration::from_millis(grace.into()),
                ));
            }
            Ok(())
        },
    )?;
    crate::local_control::write_response(&mut stream, &response)
}

/// Run one sealed job. Only the privileged unit-creation helper may write the
/// spec, and this binary refuses execution outside its fixed systemd unit.
pub fn run(spec: SupervisorSpecV1) -> io::Result<JobStatusV1> {
    run_in(spec, false)
}
/// Run one sealed job inside its same-account systemd user unit.
pub fn run_user(spec: SupervisorSpecV1) -> io::Result<JobStatusV1> {
    run_in(spec, true)
}
fn run_in(spec: SupervisorSpecV1, user: bool) -> io::Result<JobStatusV1> {
    let uid = crate::euid();
    let gid = crate::egid();
    if (uid == 0) == user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "supervisor requires privileged unit identity",
        ));
    }
    spec.request.validate().map_err(other)?;
    if spec.status.state != JobStateV1::Accepted
        || spec.request.target_id != spec.status.job.target_id
        || !std::path::Path::new(&spec.request.cwd).is_absolute()
        || spec.payload_uid == 0
        || (!user
            && (spec.payload_uid == spec.api_uid
                || spec.payload_gid == spec.api_gid
                || spec.payload_groups.contains(&spec.api_gid)))
        || (user
            && (spec.payload_uid != uid
                || spec.api_uid != uid
                || spec.payload_gid != gid
                || spec.api_gid != gid))
        || spec
            .request
            .canonical_digest(&spec.status.guarantees.profile)
            .map_err(other)?
            != spec.request_digest
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sealed job does not match accepted request",
        ));
    }
    let cgroup = DelegatedJobCgroup::enter(&spec.resource_limits)?;
    if !cgroup.matches_job(&spec.status.job.job_id) {
        return Err(other("supervisor unit does not match sealed job"));
    }
    let mut store = JobStore::open(&spec.job_directory).map_err(other)?;
    if store.state().request_digest != spec.request_digest || store.state().status != spec.status {
        return Err(other("durable admission does not match sealed spec"));
    }
    // Only root (the helper) reaches the job directory and its socket.
    if !user {
        chown(&spec.job_directory, Some(0), Some(0))?;
    }
    fs::set_permissions(&spec.job_directory, fs::Permissions::from_mode(0o700))?;
    let mut spool = Spool::open(
        &spec.job_directory.join("output.log"),
        0,
        spec.request
            .output_limit_bytes
            .unwrap_or(crate::contract::DEFAULT_OUTPUT_BYTES),
    )?;
    if spec.control_socket.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "control endpoint already exists",
        ));
    }
    let listener = UnixListener::bind(&spec.control_socket)?;
    fs::set_permissions(&spec.control_socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    store
        .transition(JobStateV1::Starting, now_ms(), None, None, None, None)
        .map_err(other)?;
    let (user, home, shell) = account_environment(spec.payload_uid)?;
    let home = PathBuf::from(home);
    // Under WSL the payload can start Windows executables as a session
    // shell can: a working interop socket and the Windows system tools on
    // PATH. A plan's own PATH or WSL_INTEROP still takes precedence.
    let wsl = crate::unix_supervisor::wsl_interop();
    let mut path = crate::executable::default_payload_path(&home);
    for directory in wsl.iter().flat_map(|wsl| &wsl.windows_path) {
        path.push(':');
        path.push_str(&directory.to_string_lossy());
    }
    // The systemd user manager starts this supervisor, so its own PATH does
    // not contain the account's local install directories. Resolve the
    // planned executable against the plan's PATH before spawning it.
    let executable = match crate::unix_supervisor::resolve_executable(
        &spec.request.executable,
        &spec.request.environment_overrides,
        &path,
    ) {
        Ok(executable) => executable,
        Err(error) => return Err(fail_launch(&mut store, &spec.control_socket, error)),
    };
    let mut command = Command::new(executable);
    command
        .args(&spec.request.argv)
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .env("USER", &user)
        .env("LOGNAME", user)
        .env("SHELL", shell)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("PAGER", "cat")
        .env("CI", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if spec.request.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    if let Some(socket) = wsl.and_then(|wsl| wsl.socket) {
        command.env("WSL_INTEROP", socket);
    }
    for (key, value) in &spec.request.environment_overrides {
        command.env(key, value);
    }
    let identity = PayloadIdentity {
        uid: spec.payload_uid,
        gid: spec.payload_gid,
        supplementary_groups: spec.payload_groups.clone(),
    };
    eprintln!(
        "job {} allow_sudo={}",
        spec.status.job.job_id, spec.allow_sudo
    );
    let mut child = match cgroup.spawn(
        &mut command,
        identity,
        std::path::Path::new(&spec.request.cwd),
        spec.allow_sudo,
    ) {
        Ok(child) => child,
        Err(error) => return Err(fail_launch(&mut store, &spec.control_socket, error)),
    };
    store
        .transition(JobStateV1::Running, now_ms(), None, None, None, None)
        .map_err(other)?;
    if let (Some(bytes), Some(mut stdin)) = (spec.request.stdin_bytes.as_ref(), child.stdin.take())
    {
        let bytes = bytes.clone();
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
    }
    let wake = Arc::new(Wake::new()?);
    let mut cgroup_events =
        cgroup.notification_files(spec.resource_limits.memory_bytes.is_some())?;
    let (tx, rx) = mpsc::sync_channel(32);
    if let Some(stdout) = child.stdout.take() {
        let sender = tx.clone();
        let wake = wake.clone();
        thread::spawn(move || read_pipe(stdout, OutputStreamV1::Stdout, sender, || wake.signal()));
    }
    if let Some(stderr) = child.stderr.take() {
        let sender = tx.clone();
        let wake = wake.clone();
        thread::spawn(move || read_pipe(stderr, OutputStreamV1::Stderr, sender, || wake.signal()));
    }
    drop(tx);
    let (exited, child_exit) = mpsc::sync_channel(1);
    let child_wake = wake.clone();
    thread::spawn(move || {
        let _ = exited.send(child.wait());
        child_wake.signal();
    });
    let deadline = spec
        .request
        .execution_timeout_ms
        .map(|millis| {
            Instant::now()
                .checked_add(Duration::from_millis(millis))
                .ok_or_else(|| other("execution deadline is out of range"))
        })
        .transpose()?;
    let mut stop: Option<(StopReason, Instant)> = None;
    let mut exit = None;
    let mut output_closed;
    let mut drain_deadline = None;
    let exit = loop {
        wake.clear()?;
        output_closed = drain_output(&rx, &mut spool, &mut store)?;
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = handle_control(stream, &store, &mut spool, &cgroup, &mut stop);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => eprintln!("supervisor accept failed: {error}"),
        }
        if exit.is_none() {
            match child_exit.try_recv() {
                Ok(result) => {
                    exit = Some(result?);
                    // A backgrounded descendant can hold the inherited pipes
                    // and keep the payload cgroup populated after the direct
                    // child exits. Bound the drain the way macOS does, or the
                    // job never finishes and holds its service slot.
                    drain_deadline =
                        Some(Instant::now() + Duration::from_millis(OUTPUT_DRAIN_GRACE_MS));
                }
                Err(TryRecvError::Empty) => (),
                Err(TryRecvError::Disconnected) => return Err(other("child wait worker stopped")),
            }
        }
        if stop.is_none()
            && spec.resource_limits.memory_bytes.is_some()
            && cgroup.payload_oom_killed()?
        {
            cgroup.kill_payload()?;
            stop = Some((StopReason::MemoryLimit, Instant::now()));
        }
        if stop.is_none() && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            cgroup.signal_payload(libc::SIGTERM)?;
            stop = Some((
                StopReason::TimedOut,
                Instant::now() + Duration::from_millis(DEFAULT_CANCEL_GRACE_MS as u64),
            ));
        }
        if let Some((_, hard_deadline)) = stop
            && Instant::now() >= hard_deadline
            && !cgroup.payload_empty()?
        {
            cgroup.kill_payload()?;
        }
        if let Some(exit) = exit
            && ((cgroup.payload_empty()? && output_closed)
                || drain_deadline.is_some_and(|at| Instant::now() >= at))
        {
            break exit;
        }
        let next_deadline = [
            stop.map(|(_, hard_deadline)| hard_deadline)
                .filter(|at| *at > Instant::now()),
            deadline.filter(|_| stop.is_none()),
            drain_deadline,
        ]
        .into_iter()
        .flatten()
        .min();
        wake.wait(
            &listener,
            &mut cgroup_events,
            next_deadline.map(|at| at.saturating_duration_since(Instant::now())),
        )?;
    };
    // Output that had not reached EOF when the drain deadline expired is kept
    // as it stands; the terminal status records the loss.
    if !output_closed {
        store
            .advance_output(store.state().status.output_cursor, true)
            .map_err(other)?;
    }
    // A payload descendant that outlived the direct child is terminated now
    // instead of after the unit stops. systemd's fixed KillMode=control-group
    // unit template remains the backstop if this supervisor exits or crashes.
    // Cleanup never decides the job's outcome.
    match cgroup.payload_empty() {
        Ok(true) => {}
        Ok(false) => {
            if let Err(error) = cgroup.kill_payload() {
                eprintln!(
                    "job {} payload cleanup failed: {error}",
                    spec.status.job.job_id
                );
            }
        }
        Err(error) => eprintln!(
            "job {} payload cleanup unavailable: {error}",
            spec.status.job.job_id
        ),
    }
    let (state, reason) = terminal_result(stop.map(|(reason, _)| reason), exit.success());
    let finished_at = now_ms();
    let mut status = store.state().status.clone();
    status.state = state;
    status.finished_at_ms = Some(finished_at);
    status.exit_code = exit.code();
    status.reason_code = Some(reason.into());
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal = exit.signal();
    }
    let outcome = terminal_outcome(&status)?;
    store
        .transition(
            state,
            finished_at,
            status.exit_code,
            status.signal,
            status.reason_code.clone(),
            Some(outcome),
        )
        .map_err(|e: StoreError| other(e))?;
    let _ = fs::remove_file(&spec.control_socket);
    Ok(store.state().status.clone())
}
