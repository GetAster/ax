//! A launchd-owned, same-account job supervisor with retained output and status.
use crate::macos_lifetime::LifetimeGroup;
use crate::unix_supervisor::{account_environment, drain_output, read_pipe, terminal_outcome};
use crate::{contract::*, spool::Spool, state::JobStore, unix_millis};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixDatagram, UnixListener, UnixStream},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Sealed launch inputs read by the macOS job supervisor.
pub struct SupervisorSpecV1 {
    /// Exact execution request admitted by the service.
    pub request: ExecRequestV1,
    /// Initial accepted status and resolved guarantees.
    pub status: JobStatusV1,
    /// Canonical digest binding the spec to the admitted request.
    pub request_digest: [u8; 32],
    /// Private directory for durable job metadata and output.
    pub job_directory: PathBuf,
    /// Local endpoint for status, output and cancellation requests.
    pub control_socket: PathBuf,
}

pub(crate) fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
pub(crate) fn private_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != crate::euid() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "job directory must be private and owned by this user",
        ));
    }
    Ok(())
}
// Used by the service-only macOS runtime (`macos_runtime`).
#[cfg_attr(not(feature = "service"), allow(dead_code))]
pub(crate) fn private_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != crate::euid()
        || meta.mode() & 0o077 != 0
        || meta.len() > limit
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "job file must be private and owned by this user",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(other("job file exceeds its size limit"));
    }
    Ok(bytes)
}
// Serialize API reads with the supervisor's initial database open. redb's own
// nonblocking lock alone lets an ordinary status read make startup fail.
fn open_job_lock(directory: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join("owner.lock"))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != crate::euid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe job ownership lock",
        ));
    }
    Ok(file)
}
// Startup must wait for a live API reader to release ownership, rather than
// abandon an accepted job when that reader takes longer than the API timeout.
fn supervisor_startup_lock(directory: &Path) -> io::Result<fs::File> {
    let file = open_job_lock(directory)?;
    loop {
        // SAFETY: flock acts on the open file description of the owned
        // `file`, which stays alive for the call, and has no preconditions
        // beyond that; EINTR retries keep the attempt bounded.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
/// Job ownership held by an API caller, released explicitly when dropped.
///
/// Closing alone is not enough: a child that another thread is spawning shares
/// the locked open file description until its exec closes the inherited copy,
/// so the lock would outlive this owner and refuse an immediate
/// re-acquisition. An unlock releases it for every duplicate at once.
// Used by the service-only macOS runtime (`macos_runtime`).
#[cfg_attr(not(feature = "service"), allow(dead_code))]
pub(crate) struct JobLock(fs::File);

impl Drop for JobLock {
    fn drop(&mut self) {
        // SAFETY: the owned file is alive and open here; LOCK_UN releases
        // the held open file description so an inherited copy in a child
        // cannot outlive this owner's lock.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

// Used by the service-only macOS runtime (`macos_runtime`).
#[cfg_attr(not(feature = "service"), allow(dead_code))]
pub(crate) fn job_lock(directory: &Path, wait: bool) -> io::Result<JobLock> {
    let file = open_job_lock(directory)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        // SAFETY: flock acts on the open file description of the owned
        // `file`, which stays alive for the call, and has no preconditions
        // beyond that; WouldBlock just reports the lock is held elsewhere.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(JobLock(file));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock || !wait || Instant::now() >= deadline {
            return Err(error);
        }
        thread::sleep(Duration::from_millis(10));
    }
}
pub(crate) fn finish(
    store: &mut JobStore,
    state: JobStateV1,
    code: Option<i32>,
    signal: Option<i32>,
    reason: &str,
) -> io::Result<()> {
    let mut status = store.state().status.clone();
    status.state = state;
    status.finished_at_ms = Some(unix_millis());
    status.exit_code = code;
    status.signal = signal;
    status.reason_code = Some(reason.into());
    let outcome = terminal_outcome(&status)?;
    store
        .transition(
            state,
            status.finished_at_ms.unwrap(),
            code,
            signal,
            status.reason_code,
            Some(outcome),
        )
        .map_err(other)
}
/// Record a known launch failure durably and remove the control endpoint.
/// Executable resolution and process spawn both fail before a payload runs, so
/// both leave `Failed` / `launch_error` rather than an uncertain supervision
/// loss that recovery would report as `Lost` / `supervisor_lost`.
fn fail_launch(store: &mut JobStore, control_socket: &Path, error: io::Error) -> io::Error {
    match finish(store, JobStateV1::Failed, None, None, "launch_error") {
        Ok(()) => {
            let _ = fs::remove_file(control_socket);
            error
        }
        Err(record) => record,
    }
}
pub(crate) fn no_resource_limits(limits: &ResourceLimitsV1) -> bool {
    limits.cpu_millis_per_second.is_none()
        && limits.memory_bytes.is_none()
        && limits.processes.is_none()
        && limits.file_bytes.is_none()
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: the stream is a live UnixStream whose fd stays valid for the
    // call, and uid/gid are valid out-parameters getpeereid writes.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}
struct PayloadGroup {
    pid: i32,
    pgid: i32,
}
impl PayloadGroup {
    fn exited(&self) -> io::Result<bool> {
        let mut info = libc::siginfo_t::default();
        // SAFETY: waitid writes the siginfo through the valid &mut pointer
        // only when it returns 0, and P_PID plus WEXITED makes si_pid
        // meaningful, so reading it on success is sound. WNOWAIT reports
        // the state without reaping: the child stays waitable and is
        // reaped by the signal path that follows.
        if unsafe {
            libc::waitid(
                libc::P_PID,
                self.pid as u32,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: waitid returned 0 above, so the siginfo is populated for
        // this P_PID wait and si_pid reads valid memory.
        Ok(unsafe { info.si_pid() } == self.pid)
    }
    fn signal(&self, signal: i32) -> io::Result<()> {
        // SAFETY: kill has no preconditions on the pid argument; a negative
        // pgid signals the whole process group, and ESRCH just means the
        // group is already gone.
        if unsafe { libc::kill(-self.pgid, signal) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Stop {
    Cancelled,
    Deadline,
    HelperLost,
}

fn control(
    mut stream: UnixStream,
    store: &JobStore,
    spool: &mut Spool,
    group: &PayloadGroup,
    stop: &mut Option<(Stop, Instant)>,
    leader_exited: bool,
) -> io::Result<()> {
    if peer_uid(&stream)? != crate::euid() {
        return Err(other("control caller belongs to another account"));
    }
    let request = crate::local_control::read_request(&mut stream)?;
    let reply = crate::unix_supervisor::dispatch(
        request,
        store,
        spool,
        || Ok(leader_exited || group.exited()?),
        |grace| {
            if stop.is_none() {
                group.signal(libc::SIGTERM)?;
                *stop = Some((
                    Stop::Cancelled,
                    Instant::now() + Duration::from_millis(grace.into()),
                ));
            }
            Ok(())
        },
    )?;
    crate::local_control::write_response(&mut stream, &reply)
}

/// Run a sealed job once. launchd owns this process, not the API connection.
pub fn run(spec: SupervisorSpecV1) -> io::Result<JobStatusV1> {
    if crate::euid() == 0 {
        return Err(other("macOS execution requires a non-root account"));
    }
    spec.request.validate().map_err(other)?;
    private_directory(&spec.job_directory)?;
    if spec.status.state != JobStateV1::Accepted
        || spec.control_socket != spec.job_directory.join("control.sock")
        || spec.status.job.target_id != spec.request.target_id
        || !no_resource_limits(&spec.status.guarantees.resource_limits)
        || spec
            .request
            .canonical_digest(&spec.status.guarantees.profile)
            .map_err(other)?
            != spec.request_digest
    {
        return Err(other("sealed job differs from its accepted request"));
    }
    let mut lifetime = LifetimeGroup::start().inspect_err(|error| {
        eprintln!("supervisor lifetime helper startup failed: {error}");
    })?;
    let _ownership = supervisor_startup_lock(&spec.job_directory).inspect_err(|error| {
        eprintln!("supervisor ownership acquisition failed: {error}");
    })?;
    let mut store = JobStore::open(&spec.job_directory).map_err(other)?;
    if store.state().status != spec.status || store.state().request_digest != spec.request_digest {
        return Err(other("job has already started or its admission differs"));
    }
    let mut spool = Spool::open(
        &spec.job_directory.join("output.log"),
        0,
        spec.request
            .output_limit_bytes
            .unwrap_or(DEFAULT_OUTPUT_BYTES),
    )?;
    let listener = UnixListener::bind(&spec.control_socket)?;
    fs::set_permissions(&spec.control_socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    store
        .transition(JobStateV1::Starting, unix_millis(), None, None, None, None)
        .map_err(other)?;
    let (user, home, shell) = account_environment(crate::euid())?;
    let home = PathBuf::from(home);
    let pgid = lifetime.pid();
    // launchd starts this supervisor, so its own PATH is not the owner's
    // shell PATH. Resolve the planned executable against the plan's PATH.
    let executable = match crate::unix_supervisor::resolve_executable(
        &spec.request.executable,
        &spec.request.environment_overrides,
        &crate::executable::default_payload_path(&home),
    ) {
        Ok(executable) => executable,
        Err(error) => return Err(fail_launch(&mut store, &spec.control_socket, error)),
    };
    let mut command = Command::new(executable);
    command
        .process_group(pgid)
        .args(&spec.request.argv)
        .current_dir(&spec.request.cwd)
        .env_clear()
        .env("PATH", crate::executable::default_payload_path(&home))
        .env("HOME", home)
        .env("USER", &user)
        .env("LOGNAME", user)
        .env("SHELL", shell)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("PAGER", "cat")
        .env("CI", "1")
        .envs(&spec.request.environment_overrides)
        .stdin(if spec.request.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Err(fail_launch(&mut store, &spec.control_socket, error)),
    };
    let group = PayloadGroup {
        pid: child.id() as i32,
        pgid,
    };
    store
        .transition(JobStateV1::Running, unix_millis(), None, None, None, None)
        .map_err(other)?;
    let (wake_read, wake_write) = UnixDatagram::pair()?;
    wake_read.set_nonblocking(true)?;
    wake_write.set_nonblocking(true)?;
    let wake_write = Arc::new(wake_write);
    let (sender, receiver) = mpsc::sync_channel(32);
    for (pipe, stream) in [
        (
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            OutputStreamV1::Stdout,
        ),
        (
            Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
            OutputStreamV1::Stderr,
        ),
    ] {
        let sender = sender.clone();
        let wake = wake_write.clone();
        thread::spawn(move || {
            read_pipe(pipe, stream, sender, || {
                let _ = wake.send(&[1]);
            })
        });
    }
    drop(sender);
    if let (Some(bytes), Some(mut stdin)) = (spec.request.stdin_bytes, child.stdin.take()) {
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
    }
    let (exit_sender, exit_receiver) = mpsc::sync_channel(1);
    let wake = wake_write.clone();
    let child_pid = child.id();
    thread::spawn(move || {
        let result = loop {
            let mut info = libc::siginfo_t::default();
            // Keep the leader unreaped until its process group has been killed.
            // This prevents a recycled PID from identifying an unrelated group.
            // SAFETY: waitid writes the siginfo through the valid &mut
            // pointer only when it returns 0, and P_PID plus WEXITED makes
            // the result meaningful; the siginfo is only read after success.
            if unsafe {
                libc::waitid(
                    libc::P_PID,
                    child_pid,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            } == 0
            {
                break Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                break Err(error);
            }
        };
        let _ = exit_sender.send(result);
        let _ = wake.send(&[1]);
    });
    let deadline = spec
        .request
        .execution_timeout_ms
        .and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let mut stop = None;
    let mut escalated = false;
    let mut exit = None;
    let mut output_closed = false;
    let mut drain_deadline = None;
    loop {
        while wake_read.recv(&mut [0u8; 256]).is_ok() {}
        output_closed |= drain_output(&receiver, &mut spool, &mut store)?;
        if exit.is_none() && !escalated && lifetime.exited()? {
            // Helper failure removes cleanup ownership even if a cancel was
            // already pending. Retain an honest lost-supervision outcome.
            stop = Some((Stop::HelperLost, Instant::now()));
            lifetime.cleanup()?;
            escalated = true;
        }
        if exit.is_none()
            && let Ok(result) = exit_receiver.try_recv()
        {
            result?;
            lifetime.cleanup()?;
            exit = Some(child.wait()?);
            drain_deadline = Some(Instant::now() + Duration::from_millis(OUTPUT_DRAIN_GRACE_MS));
        }
        if exit.is_some()
            && (output_closed || drain_deadline.is_some_and(|at| Instant::now() >= at))
        {
            break;
        }
        if let Ok((stream, _)) = listener.accept() {
            let _ = control(
                stream,
                &store,
                &mut spool,
                &group,
                &mut stop,
                exit.is_some(),
            );
        }
        if exit.is_none() && stop.is_none() && deadline.is_some_and(|at| Instant::now() >= at) {
            group.signal(libc::SIGTERM)?;
            stop = Some((
                Stop::Deadline,
                Instant::now() + Duration::from_millis(DEFAULT_CANCEL_GRACE_MS.into()),
            ));
        }
        if exit.is_none() && !escalated && stop.is_some_and(|(_, at)| Instant::now() >= at) {
            lifetime.cleanup()?;
            escalated = true;
        }
        let next = [
            deadline.filter(|_| exit.is_none() && stop.is_none()),
            stop.map(|(_, at)| at)
                .filter(|at| exit.is_none() && *at > Instant::now()),
            drain_deadline,
        ]
        .into_iter()
        .flatten()
        .min();
        let timeout = next
            .map(|at| {
                at.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(i32::MAX as u128) as i32
            })
            .unwrap_or(-1);
        let mut descriptors = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: lifetime.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the descriptors array is live for the call and the len
        // argument matches it; poll reads only its own fds. The lifetime
        // entry's fd is an owned open fd.
        if unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout,
            )
        } < 0
            && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
        {
            return Err(io::Error::last_os_error());
        }
    }
    if !output_closed {
        store
            .advance_output(store.state().status.output_cursor, true)
            .map_err(other)?;
    }
    let exited = exit.unwrap();
    let (state, reason) = match stop {
        Some((Stop::Cancelled, _)) => (JobStateV1::Cancelled, "cancelled"),
        Some((Stop::Deadline, _)) => (JobStateV1::TimedOut, "deadline"),
        Some((Stop::HelperLost, _)) => (JobStateV1::Lost, "lifetime_helper_lost"),
        None if exited.success() => (JobStateV1::Succeeded, REASON_NORMAL_EXIT),
        None => (JobStateV1::Failed, REASON_NONZERO_EXIT),
    };
    finish(&mut store, state, exited.code(), exited.signal(), reason)?;
    let _ = fs::remove_file(&spec.control_socket);
    Ok(store.state().status.clone())
}
