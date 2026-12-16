//! Root-owned fixed-configuration launch and recovery boundary.
use crate::{
    contract::*,
    linux_supervisor::{SupervisorSpecV1, terminal_outcome},
    local_control::{self, ControlRequestV1, ControlResponseV1},
    spool::Spool,
    state::JobStore,
    unix_millis,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak, mpsc},
    time::{Duration, Instant},
};

/// Connection failures that can mean "the supervisor is starting, busy or
/// restarting", as opposed to protocol or data corruption. None of these
/// proves the payload stopped.
fn transient_control_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
    )
}

const MAX_MESSAGE: u64 = MAX_LOCAL_MESSAGE_BYTES as u64;
/// Responses are read by the unprivileged API, and job enumeration grows
/// with retained jobs, so they get a larger bound than root-side reads.
const MAX_RESPONSE: u64 = 32 * 1024 * 1024;
/// Concurrent request workers. Further connections wait in the listen queue.
const WORKERS: usize = 8;
/// Finished jobs whose final status is kept in memory.
const MAX_FINISHED: usize = 4096;
/// Finished jobs whose output spool stays open for paging.
const MAX_OPEN_SPOOLS: usize = 16;
/// Pending audit outcomes returned per request.
const MAX_OUTCOMES_PER_CALL: usize = 256;
/// Concurrent jobs the helper admits, matching the ledger.
const MAX_ACTIVE_JOBS: usize = crate::ledger::MAX_ACTIVE_JOBS;
/// A job folder without durable state, older than this and with no running
/// unit, is a launch that failed part way and is moved aside.
const INCOMPLETE_LAUNCH_AGE: Duration = Duration::from_secs(600);
const QUARANTINE: &str = "quarantine";

/// Root-owned configuration for the Linux execution helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    /// Unix socket receiving requests from the authorized API account.
    pub socket: PathBuf,
    /// Private root of the helper’s durable job directories.
    pub state_root: PathBuf,
    /// Fixed executable the helper may launch as the job supervisor.
    pub supervisor: PathBuf,
    /// Absolute path of the validated systemd-run executable.
    pub systemd_run: PathBuf,
    /// Numeric user ID allowed to call the helper.
    pub api_uid: u32,
    /// Primary group ID used for API access to the local socket.
    pub api_gid: u32,
    /// Numeric user ID assigned to the payload.
    pub payload_uid: u32,
    /// Primary group ID assigned to the payload.
    pub payload_gid: u32,
    /// Supplementary group IDs assigned to the payload.
    pub payload_groups: Vec<u32>,
    /// Whether the configured payload account may use sudo.
    #[serde(default)]
    pub allow_sudo: bool,
    /// Resource ceilings enforced for the configured payload account.
    pub resource_limits: ResourceLimitsV1,
}

/// Bounded request from the Exec API to the Linux helper.
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequestV1 {
    /// Start an admitted job using a sealed launch specification.
    Launch {
        /// Exact execution request admitted by the API.
        request: Box<ExecRequestV1>,
        /// Accepted job state and effective execution guarantees.
        status: Box<JobStatusV1>,
        /// Canonical request digest used to confirm launch inputs.
        request_digest: [u8; 32],
    },
    /// Read one job’s retained status.
    Status {
        /// Identifier of the job to inspect.
        job_id: String,
    },
    /// Subscribe to committed state and output notifications for a job.
    Watch {
        /// Identifier of the job to watch.
        job_id: String,
    },
    /// Read a page of retained job output.
    Output {
        /// Identifier of the job whose output is requested.
        job_id: String,
        /// First output sequence to include.
        cursor: u64,
        /// Maximum page budget in bytes.
        max_bytes: u32,
    },
    /// Ask the supervisor to stop the job.
    Cancel {
        /// Identifier of the job to cancel.
        job_id: String,
        /// Optional grace interval in milliseconds before a forced stop.
        grace_ms: Option<u32>,
    },
    /// Mark the pending terminal audit outcome as recorded.
    AckOutcome {
        /// Identifier of the job whose audit outcome was accepted.
        job_id: String,
    },
    /// Probe whether the helper is responding.
    Ping,
    /// Read the helper’s effective sudo policy.
    PrivilegePolicy,
    /// Probe whether the helper supports job change notifications.
    WatchSupport,
    /// Read one bounded batch of unacknowledged terminal audit outcomes.
    PendingOutcomes,
    /// Jobs that are not terminal. `complete` is false when some job's state
    /// could not be read.
    Enumerate,
}

/// Retained terminal audit outcome awaiting acknowledgement.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOutcomeV1 {
    /// Identifier of the job that produced the outcome.
    pub job_id: String,
    /// Encoded audit outcome, carried as standard base64 in JSON.
    #[serde(with = "base64_bytes")]
    pub outcome: Vec<u8>,
}

/// Response from the Linux helper.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum HelperResponseV1 {
    /// Latest committed status of the requested job.
    Status(Box<JobStatusV1>),
    /// Requested page of captured stdout and stderr.
    Output(OutputPageV1),
    /// Acknowledgement of a cancellation request.
    Cancel(CancelReceiptV1),
    /// Bounded batch of terminal audit outcomes awaiting acknowledgement.
    Outcomes(Vec<PendingOutcomeV1>),
    /// The helper accepted an operation with no result payload.
    Ack,
    /// Effective privilege policy for the configured account.
    PrivilegePolicy {
        /// Whether the configured payload account may use sudo.
        allow_sudo: bool,
    },
    /// Retained jobs the helper could enumerate.
    Jobs {
        /// Nonterminal job statuses read by the helper.
        jobs: Vec<JobStatusV1>,
        /// Whether every job’s state could be checked.
        complete: bool,
    },
    /// Application error safe to return to the caller.
    Error(ExecErrorV1),
}

/// Translate helper I/O failures to bounded public Exec errors.
pub fn safe_error(error: &io::Error) -> ExecErrorV1 {
    let (code, message) = match error.kind() {
        io::ErrorKind::OutOfMemory => (
            ExecErrorCodeV1::ResourceExhausted,
            "job storage admission limit reached",
        ),
        io::ErrorKind::NotFound => (ExecErrorCodeV1::JobNotFound, "job not found"),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => (
            ExecErrorCodeV1::InvalidArgument,
            "invalid local job request",
        ),
        io::ErrorKind::PermissionDenied => {
            (ExecErrorCodeV1::PermissionDenied, "job operation denied")
        }
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => (
            ExecErrorCodeV1::SupervisorUnavailable,
            "supervisor unavailable",
        ),
        _ => (ExecErrorCodeV1::BackendFailure, "job backend failed"),
    };
    ExecErrorV1 {
        code,
        safe_message: message.into(),
        request_id: None,
        job_id: None,
        retryable: matches!(code, ExecErrorCodeV1::SupervisorUnavailable),
        retry_after_ms: None,
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "job not found")
}

fn private_root(path: &Path, gid: u32) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(other("helper paths must be absolute"));
    }
    // Every ancestor must be root-owned and not writable by group/other.
    for ancestor in path.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(other("unsafe helper path ancestor"));
        }
    }
    std::os::unix::fs::chown(path, Some(0), Some(gid))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o710))
}

// Linux pathname Unix sockets include a trailing NUL in sun_path[108].
fn validate_socket_path(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() || path.as_os_str().as_bytes().len() >= 108 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper socket pathname exceeds Linux Unix socket capacity",
        ));
    }
    Ok(())
}

/// Canonical job ID; anything that is not a UUID is rejected.
fn id(id: &str) -> io::Result<String> {
    crate::job_id::parse(id)
        .map(|id| id.to_string())
        .map_err(other)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    crate::unpoisoned(mutex.lock())
}

impl HelperConfig {
    /// Validate the helper account, paths and fixed supervisor configuration.
    pub fn validate(&self) -> io::Result<()> {
        validate_socket_path(&self.socket)?;
        validate_socket_path(
            &self
                .state_root
                .join("ffffffff-ffff-ffff-ffff-ffffffffffff")
                .join("control.sock"),
        )?;
        if crate::euid() != 0
            || self.api_uid == 0
            || self.payload_uid == 0
            || self.payload_gid == 0
            || self.payload_groups.contains(&0)
            || self.api_uid == self.payload_uid
            || self.api_gid == self.payload_gid
            || self.payload_groups.contains(&self.api_gid)
        {
            return Err(other("invalid helper execution identity"));
        }
        private_root(&self.state_root, self.api_gid)?;
        for binary in [
            &self.supervisor,
            &self.systemd_run,
            Path::new(crate::systemd_unit::SYSTEMCTL),
        ] {
            if !binary.is_absolute() {
                return Err(other("helper binary must be absolute"));
            }
            let m = fs::symlink_metadata(binary)?;
            if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err(other("unsafe helper executable"));
            }
            for ancestor in binary
                .parent()
                .ok_or_else(|| other("missing binary parent"))?
                .ancestors()
            {
                let m = fs::symlink_metadata(ancestor)?;
                if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                    return Err(other("unsafe helper binary ancestor"));
                }
            }
        }
        Ok(())
    }

    /// Validate the configuration and serve the API until the listener fails.
    pub fn serve(&self) -> io::Result<()> {
        self.validate()?;
        private_root(
            self.socket
                .parent()
                .ok_or_else(|| other("socket parent missing"))?,
            self.api_gid,
        )?;
        let _lifetime = self.lifetime_lock()?;
        if let Ok(metadata) = fs::symlink_metadata(&self.socket) {
            use std::os::unix::fs::FileTypeExt;
            if !metadata.file_type().is_socket() || metadata.uid() != 0 {
                return Err(other("unsafe stale helper endpoint"));
            }
            fs::remove_file(&self.socket)?;
        }
        let listener = UnixListener::bind(&self.socket)?;
        std::os::unix::fs::chown(&self.socket, Some(0), Some(self.api_gid))?;
        fs::set_permissions(&self.socket, fs::Permissions::from_mode(0o660))?;
        Helper::new(self.clone()).serve(listener)
    }

    fn lifetime_lock(&self) -> io::Result<fs::File> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.socket.with_extension("lock"))?;
        let metadata = lock.metadata()?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
            return Err(other("unsafe helper lifetime lock"));
        }
        // SAFETY: the descriptor belongs to the live lock File and stays
        // open for the call; flock takes no pointers and applies the
        // advisory lock to that descriptor only.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "helper already running",
            ));
        }
        Ok(lock)
    }
}

/// Same-UID job storage and launch backend. It is called in-process by the
/// API; it exposes no privileged helper socket and never changes OS accounts.
pub struct UserBackend(Arc<Helper>);
impl UserBackend {
    /// Open the same-account backend with sudo disabled.
    pub fn open(
        state_root: PathBuf,
        supervisor: PathBuf,
        limits: ResourceLimitsV1,
    ) -> io::Result<Self> {
        Self::open_with_sudo_policy(state_root, supervisor, limits, false)
    }
    /// Open the same-account backend with the owner-selected sudo policy.
    pub fn open_with_sudo_policy(
        state_root: PathBuf,
        supervisor: PathBuf,
        limits: ResourceLimitsV1,
        allow_sudo: bool,
    ) -> io::Result<Self> {
        let uid = crate::euid();
        let gid = crate::egid();
        if uid == 0 || !state_root.is_absolute() || !supervisor.is_absolute() {
            return Err(other(
                "user backend requires a non-root account and absolute paths",
            ));
        }
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&state_root)?;
        let meta = fs::symlink_metadata(&state_root)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(other(
                "user job directory must be owned by this user and mode 0700",
            ));
        }
        validate_socket_path(
            &state_root.join("ffffffff-ffff-ffff-ffff-ffffffffffff/control.sock"),
        )?;
        // SAFETY: a size of zero with a null list pointer is the
        // documented query form: the kernel returns the supplementary
        // group count without writing through the pointer.
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut groups = vec![0; count as usize];
        // SAFETY: groups has count gid_t slots from the query above, so
        // the pointer is valid for the count elements the kernel writes.
        if unsafe { libc::getgroups(count, groups.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Helper::with_mode(
            HelperConfig {
                socket: state_root.join("unused.sock"),
                state_root,
                supervisor,
                systemd_run: "/usr/bin/systemd-run".into(),
                api_uid: uid,
                api_gid: gid,
                payload_uid: uid,
                payload_gid: gid,
                payload_groups: groups,
                allow_sudo,
                resource_limits: limits,
            },
            true,
        )))
    }
    /// Execute a helper request directly in the same-account backend.
    pub fn call(&self, request: HelperRequestV1) -> io::Result<HelperResponseV1> {
        self.0.handle(request)
    }
    pub(crate) fn subscribe(&self, job_id: &str) -> io::Result<UnixStream> {
        let (reader, writer) = UnixStream::pair()?;
        self.0.start_watch(job_id, writer)?;
        Ok(reader)
    }
}

/// Committed terminal state and retained-output metadata.
struct Finished {
    status: JobStatusV1,
    output_truncated: bool,
    outcome_acknowledged: bool,
}

/// Helper state shared by its request workers.
struct Helper {
    user_mode: bool,
    config: HelperConfig,
    /// Serializes admission and retention cleanup.
    launch: Mutex<()>,
    /// One lock per job, held for every use of that job's durable state, so
    /// concurrent requests never contend for its database lock.
    jobs: Mutex<HashMap<String, Weak<Mutex<()>>>>,
    /// Jobs with committed terminal state. Requests need neither systemd nor the
    /// supervisor.
    finished: Mutex<HashMap<String, Finished>>,
    watches: Arc<std::sync::atomic::AtomicUsize>,
    /// Open output spools of recently paged finished jobs.
    spools: Mutex<VecDeque<(String, Spool)>>,
}

impl Helper {
    fn new(config: HelperConfig) -> Arc<Self> {
        Self::with_mode(config, false)
    }
    fn with_mode(config: HelperConfig, user_mode: bool) -> Arc<Self> {
        Arc::new(Self {
            user_mode,
            config,
            launch: Mutex::new(()),
            jobs: Mutex::new(HashMap::new()),
            finished: Mutex::new(HashMap::new()),
            watches: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            spools: Mutex::new(VecDeque::new()),
        })
    }

    fn serve(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        let (release, permits) = mpsc::sync_channel::<()>(WORKERS);
        for _ in 0..WORKERS {
            let _ = release.send(());
        }
        loop {
            // Wait for a free worker before accepting, so callers queue
            // rather than being dropped.
            let permit = crate::helper_permit::WorkerPermit::acquire(&permits, &release)?;
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) => {
                    eprintln!("helper accept failed: {error}");
                    permit.release();
                    // Running out of descriptors must not become a busy loop.
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let helper = self.clone();
            std::thread::spawn(move || {
                // The guard returns the permit when this thread exits, panic
                // unwind included: a lost permit would eventually block the
                // accept loop for good.
                let _permit = permit;
                helper.respond(stream);
            });
        }
    }

    fn respond(&self, mut stream: UnixStream) {
        if peer_uid(&stream).ok() != Some(self.config.api_uid)
            || stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .is_err()
            || stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .is_err()
        {
            return;
        }
        let request = read_request(&mut stream);
        if let Ok(HelperRequestV1::Watch { job_id }) = &request {
            let watched = stream
                .try_clone()
                .and_then(|socket| self.start_watch(job_id, socket));
            if let Err(error) = watched {
                let _ = crate::linux_watch::write_frame(&mut stream, Err(safe_error(&error)));
            }
            return;
        }
        let response = request
            .and_then(|request| self.handle(request))
            .unwrap_or_else(|error| HelperResponseV1::Error(safe_error(&error)));
        match serde_json::to_vec(&response) {
            Ok(bytes) => {
                let _ = stream.write_all(&bytes);
            }
            Err(error) => eprintln!("helper response encoding failed: {error}"),
        }
    }

    fn start_watch(&self, job_id: &str, stream: UnixStream) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        let job = id(job_id)?;
        let watcher = crate::linux_watch::Watch::open(&self.directory(&job))?;
        if self.watches.fetch_add(1, Ordering::AcqRel) >= 64 {
            self.watches.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "job notification limit reached",
            ));
        }
        struct Permit(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for Permit {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let permit = Permit(self.watches.clone());
        std::thread::Builder::new()
            .name("ax-job-watch".into())
            .spawn(move || {
                let _permit = permit;
                let _ = watcher.serve(stream);
            })?;
        Ok(())
    }

    fn handle(&self, request: HelperRequestV1) -> io::Result<HelperResponseV1> {
        match request {
            HelperRequestV1::Watch { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watch requires a streaming connection",
            )),
            HelperRequestV1::Ping | HelperRequestV1::WatchSupport => Ok(HelperResponseV1::Ack),
            HelperRequestV1::PrivilegePolicy => Ok(HelperResponseV1::PrivilegePolicy {
                allow_sudo: self.config.allow_sudo,
            }),
            HelperRequestV1::Launch {
                request,
                status,
                request_digest,
            } => {
                let _launch = lock(&self.launch);
                let request_id = request.request_id.clone();
                let caller = status.caller_id.clone();
                let target = request.target_id.clone();
                self.launch(*request, *status, request_digest).inspect_err(|error| {
                    eprintln!("Exec helper launch failed: request_id={request_id} caller={caller} target={target} error={error}");
                })
            }
            HelperRequestV1::Enumerate => Ok(self.enumerate()),
            HelperRequestV1::PendingOutcomes => Ok(self.pending_outcomes()),
            HelperRequestV1::AckOutcome { job_id } => {
                let job = id(&job_id)?;
                let _job = self.lock_job(&job);
                self.acknowledge_outcome(&job)
            }
            HelperRequestV1::Status { job_id } => self.job(&job_id, ControlRequestV1::Status),
            HelperRequestV1::Output {
                job_id,
                cursor,
                max_bytes,
            } => self.job(&job_id, ControlRequestV1::Output { cursor, max_bytes }),
            HelperRequestV1::Cancel { job_id, grace_ms } => {
                self.job(&job_id, ControlRequestV1::Cancel { grace_ms })
            }
        }
    }

    fn lock_job(&self, job: &str) -> Arc<Mutex<()>> {
        let mut jobs = lock(&self.jobs);
        if let Some(existing) = jobs.get(job).and_then(Weak::upgrade) {
            return existing;
        }
        jobs.retain(|_, held| held.strong_count() > 0);
        let fresh = Arc::new(Mutex::new(()));
        jobs.insert(job.to_owned(), Arc::downgrade(&fresh));
        fresh
    }

    fn directory(&self, job: &str) -> PathBuf {
        self.config.state_root.join(job)
    }

    fn sealed_path(&self, job: &str) -> PathBuf {
        self.config.state_root.join(format!("{job}.json"))
    }

    /// The sealed launch specification, read without following links.
    fn read_sealed(&self, job: &str) -> io::Result<SupervisorSpecV1> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.sealed_path(job))?;
        let mut bytes = Vec::new();
        file.take(MAX_MESSAGE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MESSAGE {
            return Err(other("sealed spec exceeds limit"));
        }
        serde_json::from_slice(&bytes).map_err(other)
    }

    /// Answer a request for one job under its lock.
    fn job(&self, job_id: &str, control: ControlRequestV1) -> io::Result<HelperResponseV1> {
        let job = id(job_id)?;
        let held = self.lock_job(&job);
        let _job = lock(&held);
        self.job_locked(&job, control)
    }

    fn job_locked(&self, job: &str, control: ControlRequestV1) -> io::Result<HelperResponseV1> {
        if lock(&self.finished).contains_key(job) {
            return self.answer_finished(job, control);
        }
        let socket = self.directory(job).join("control.sock");
        match local_control::call(&socket, &control) {
            Ok(response) => {
                return Ok(match response {
                    ControlResponseV1::Status(s) => HelperResponseV1::Status(s),
                    ControlResponseV1::Output(p) => HelperResponseV1::Output(p),
                    ControlResponseV1::Cancel(c) => HelperResponseV1::Cancel(c),
                    ControlResponseV1::Error(e) => HelperResponseV1::Error(e),
                });
            }
            Err(e) if transient_control_error(&e) => {}
            Err(e) => return Err(e),
        }
        // A live unit's supervisor may not have bound its control socket yet
        // (the unit just started) or may be busy; systemd is the authority for
        // liveness. While the unit is alive, give the control endpoint a
        // bounded chance instead of failing: the store cannot be opened here
        // without risking the supervisor's exclusive lock, and a starting job
        // must still be observable.
        if crate::systemd_unit::confirm_stopped_in(job, self.user_mode)
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                std::thread::sleep(Duration::from_millis(25));
                match local_control::call(&socket, &control) {
                    Ok(response) => {
                        return Ok(match response {
                            ControlResponseV1::Status(s) => HelperResponseV1::Status(s),
                            ControlResponseV1::Output(p) => HelperResponseV1::Output(p),
                            ControlResponseV1::Cancel(c) => HelperResponseV1::Cancel(c),
                            ControlResponseV1::Error(e) => HelperResponseV1::Error(e),
                        });
                    }
                    Err(e) if transient_control_error(&e) => {
                        if Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "supervisor unit alive but its control endpoint never answered",
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        // A supervisor can exit after accepting a control connection but
        // before replying. Recover from its durable state only after systemd
        // proves the unit stopped; an active unit stays unavailable.
        self.recover(job)?;
        self.answer_finished(job, control)
    }

    /// Read terminal state, or settle a proven-stopped nonterminal supervisor as Lost.
    /// Caller holds the job lock.
    fn recover(&self, job: &str) -> io::Result<()> {
        let directory = self.directory(job);
        if !directory.join("state.redb").is_file() {
            return Err(not_found());
        }
        // Never open the store while the unit could be alive: redb holds an
        // exclusive lock and the supervisor opens the same file as its unit
        // starts, so racing its initial open here can fail the launch.
        match crate::systemd_unit::confirm_stopped_in(job, self.user_mode) {
            Ok(()) => {
                let mut store = JobStore::open(&directory).map_err(other)?;
                if !store.state().status.state.is_terminal() {
                    let at = unix_millis();
                    let mut status = store.state().status.clone();
                    status.state = JobStateV1::Lost;
                    status.finished_at_ms = Some(at);
                    status.reason_code = Some("supervisor_lost".into());
                    store
                        .transition(
                            JobStateV1::Lost,
                            at,
                            None,
                            None,
                            status.reason_code.clone(),
                            Some(terminal_outcome(&status)?),
                        )
                        .map_err(other)?;
                }
                self.remember_store(job, &store);
                Ok(())
            }
            // systemd says the unit is alive: the supervisor holds the store's
            // exclusive lock, so opening it here can only race the launch or
            // steal the lock from a running supervisor. Fail closed.
            Err(unavailable) if unavailable.kind() == io::ErrorKind::WouldBlock => Err(unavailable),
            // systemd has nothing to say about this unit (a clean finish
            // collects it before the next poll, or it never existed). A
            // committed terminal record still proves the payload cgroup
            // emptied, so accept exactly that; anything else stays
            // unavailable until the manager can answer.
            Err(unavailable) => match JobStore::open(&directory) {
                Ok(store) if store.state().status.state.is_terminal() => {
                    self.remember_store(job, &store);
                    Ok(())
                }
                _ => Err(unavailable),
            },
        }
    }

    fn remember_store(&self, job: &str, store: &JobStore) {
        let state = store.state();
        self.remember_finished(
            job,
            Finished {
                status: state.status.clone(),
                output_truncated: state.output_truncated,
                outcome_acknowledged: state.pending_audit_outcome.is_none(),
            },
        );
    }

    fn remember_finished(&self, job: &str, finished: Finished) {
        let mut all = lock(&self.finished);
        if all.len() >= MAX_FINISHED
            && !all.contains_key(job)
            && let Some(oldest) = all
                .iter()
                .min_by_key(|(_, known)| known.status.finished_at_ms)
                .map(|(job, _)| job.clone())
        {
            all.remove(&oldest);
        }
        all.insert(job.to_owned(), finished);
    }

    fn forget(&self, job: &str) {
        lock(&self.finished).remove(job);
        lock(&self.spools).retain(|(open, _)| open != job);
    }

    /// Serve a request for a finished job from its durable state. Caller
    /// holds the job lock and the job is in `finished`.
    fn answer_finished(
        &self,
        job: &str,
        control: ControlRequestV1,
    ) -> io::Result<HelperResponseV1> {
        let (status, truncated) = {
            let finished = lock(&self.finished);
            let known = finished.get(job).ok_or_else(not_found)?;
            (known.status.clone(), known.output_truncated)
        };
        Ok(match control {
            ControlRequestV1::Status => HelperResponseV1::Status(Box::new(status)),
            ControlRequestV1::Cancel { .. } => HelperResponseV1::Cancel(CancelReceiptV1 {
                job: status.job,
                accepted_at_ms: unix_millis(),
                already_terminal: true,
            }),
            ControlRequestV1::Output { cursor, max_bytes } => {
                let expired = status
                    .finished_at_ms
                    .is_some_and(|at| unix_millis().saturating_sub(at) >= OUTPUT_RETENTION_MS);
                if expired {
                    lock(&self.spools).retain(|(open, _)| open != job);
                    let _ = fs::remove_file(self.directory(job).join("output.log"));
                    return Ok(HelperResponseV1::Error(ExecErrorV1 {
                        code: ExecErrorCodeV1::OutputExpired,
                        safe_message: "job output expired".into(),
                        request_id: None,
                        job_id: Some(job.to_owned()),
                        retryable: false,
                        retry_after_ms: None,
                    }));
                }
                let mut spool = self.take_spool(job, &status, truncated)?;
                let page = spool.page(cursor, max_bytes, true);
                let mut spools = lock(&self.spools);
                spools.push_back((job.to_owned(), spool));
                while spools.len() > MAX_OPEN_SPOOLS {
                    spools.pop_front();
                }
                HelperResponseV1::Output(page?)
            }
        })
    }

    /// An open spool for a finished job: a cached one, or one opened (and
    /// verified) now.
    fn take_spool(&self, job: &str, status: &JobStatusV1, truncated: bool) -> io::Result<Spool> {
        {
            let mut spools = lock(&self.spools);
            if let Some(position) = spools.iter().position(|(open, _)| open == job)
                && let Some((_, spool)) = spools.remove(position)
            {
                return Ok(spool);
            }
        }
        let limit = self
            .read_sealed(job)?
            .request
            .output_limit_bytes
            .unwrap_or(DEFAULT_OUTPUT_BYTES);
        let mut spool = Spool::open(
            &self.directory(job).join("output.log"),
            status.output_cursor,
            limit,
        )?;
        spool.restore_truncated(truncated);
        Ok(spool)
    }

    fn acknowledge_outcome(&self, job: &str) -> io::Result<HelperResponseV1> {
        let mut store = JobStore::open(&self.directory(job)).map_err(other)?;
        store.mark_audit_outcome_submitted().map_err(other)?;
        if let Some(known) = lock(&self.finished).get_mut(job) {
            known.outcome_acknowledged = true;
        }
        Ok(HelperResponseV1::Ack)
    }

    /// Job IDs of the folders under the state root.
    fn job_ids(&self) -> io::Result<Vec<String>> {
        let mut jobs = Vec::new();
        for entry in fs::read_dir(&self.config.state_root)? {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            if let Some(job) = entry.file_name().to_str().and_then(|name| id(name).ok()) {
                jobs.push(job);
            }
        }
        Ok(jobs)
    }

    /// Jobs that are not terminal. A job whose state cannot be read is
    /// skipped and the result marked incomplete; it never hides the others.
    fn enumerate(&self) -> HelperResponseV1 {
        let Ok(ids) = self.job_ids() else {
            return HelperResponseV1::Jobs {
                jobs: Vec::new(),
                complete: false,
            };
        };
        let mut jobs = Vec::new();
        let mut complete = true;
        for job in ids {
            if lock(&self.finished).contains_key(&job) {
                continue;
            }
            match self.job(&job, ControlRequestV1::Status) {
                Ok(HelperResponseV1::Status(status)) if !status.state.is_terminal() => {
                    jobs.push(*status);
                }
                Ok(HelperResponseV1::Status(_)) => {}
                _ => complete = false,
            }
        }
        HelperResponseV1::Jobs { jobs, complete }
    }

    /// Unacknowledged terminal outcomes of finished jobs, bounded per call.
    fn pending_outcomes(&self) -> HelperResponseV1 {
        let candidates: Vec<String> = lock(&self.finished)
            .iter()
            .filter(|(_, known)| !known.outcome_acknowledged)
            .map(|(job, _)| job.clone())
            .collect();
        let mut outcomes = Vec::new();
        for job in candidates {
            if outcomes.len() >= MAX_OUTCOMES_PER_CALL {
                break;
            }
            let held = self.lock_job(&job);
            let _job = lock(&held);
            match JobStore::open(&self.directory(&job)) {
                Ok(store) => match store.state().pending_audit_outcome.clone() {
                    Some(outcome) => outcomes.push(PendingOutcomeV1 {
                        job_id: job,
                        outcome,
                    }),
                    None => {
                        if let Some(known) = lock(&self.finished).get_mut(&job) {
                            known.outcome_acknowledged = true;
                        }
                    }
                },
                Err(error) => eprintln!("outcome state unavailable for {job}: {error}"),
            }
        }
        HelperResponseV1::Outcomes(outcomes)
    }

    fn launch(
        &self,
        request: ExecRequestV1,
        status: JobStatusV1,
        digest: [u8; 32],
    ) -> io::Result<HelperResponseV1> {
        request.validate().map_err(other)?;
        let active = self.cleanup_and_count_active()?;
        if active >= MAX_ACTIVE_JOBS {
            let message = format!(
                "Active job limit reached: active={active} limit={MAX_ACTIVE_JOBS} requested=1"
            );
            eprintln!(
                "Exec helper admission failed: request_id={} caller={} target={} {message}",
                request.request_id, status.caller_id, request.target_id
            );
            return Ok(HelperResponseV1::Error(ExecErrorV1 {
                code: ExecErrorCodeV1::ResourceExhausted,
                safe_message: message,
                request_id: Some(request.request_id.clone()),
                job_id: None,
                retryable: false,
                retry_after_ms: None,
            }));
        }
        let job = id(&status.job.job_id)?;
        if status.state != JobStateV1::Accepted
            || status.output_cursor != 0
            || status.guarantees.resource_limits != self.config.resource_limits
            || request.target_id != status.job.target_id
            || request
                .canonical_digest(&status.guarantees.profile)
                .map_err(other)?
                != digest
        {
            return Err(other("launch does not match admitted job"));
        }
        let directory = self.directory(&job);
        let held = self.lock_job(&job);
        let _job = lock(&held);
        drop(JobStore::create(&directory, status.clone(), digest).map_err(other)?);
        // Only root (this helper and the supervisor) reaches job state.
        if !self.user_mode {
            std::os::unix::fs::chown(&directory, Some(0), Some(0))?;
        }
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let sealed = self.sealed_path(&job);
        let spec = SupervisorSpecV1 {
            request,
            status: status.clone(),
            request_digest: digest,
            job_directory: directory.clone(),
            control_socket: directory.join("control.sock"),
            api_uid: self.config.api_uid,
            api_gid: self.config.api_gid,
            payload_uid: self.config.payload_uid,
            payload_gid: self.config.payload_gid,
            payload_groups: self.config.payload_groups.clone(),
            allow_sudo: self.config.allow_sudo,
            resource_limits: self.config.resource_limits.clone(),
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&sealed)?;
        file.write_all(&serde_json::to_vec(&spec).map_err(other)?)?;
        file.sync_all()?;
        fs::File::open(&self.config.state_root)?.sync_all()?;
        crate::systemd_unit::create_in(
            &job,
            &self.config.supervisor,
            &sealed,
            &self.config.systemd_run,
            self.user_mode,
        )?;
        Ok(HelperResponseV1::Status(Box::new(status)))
    }

    /// Unreadable jobs count as active until their state can be established.
    fn cleanup_and_count_active(&self) -> io::Result<usize> {
        let mut active = 0usize;
        for job in self.job_ids()? {
            let held = self.lock_job(&job);
            let _job = lock(&held);
            match self.cleanup_job(&job) {
                Ok(running) => active += usize::from(running),
                Err(error) => {
                    eprintln!("job {job} unreadable during admission: {error}");
                    active += 1;
                }
            }
        }
        Ok(active)
    }

    /// Expire terminal output and acknowledged job records. Caller holds the job lock.
    fn cleanup_job(&self, job: &str) -> io::Result<bool> {
        let directory = self.directory(job);
        let status = match self.job_locked(job, ControlRequestV1::Status) {
            Ok(HelperResponseV1::Status(status)) => *status,
            Ok(HelperResponseV1::Error(error)) if error.code == ExecErrorCodeV1::JobNotFound => {
                return self.quarantine_incomplete(job).map(|()| false);
            }
            Ok(_) => return Err(other("unexpected job status response")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return self.quarantine_incomplete(job).map(|()| false);
            }
            Err(error) => return Err(error),
        };
        if !status.state.is_terminal() {
            return Ok(true);
        }
        let now = unix_millis();
        let age = now.saturating_sub(status.finished_at_ms.unwrap_or(now));
        if age >= OUTPUT_RETENTION_MS {
            lock(&self.spools).retain(|(open, _)| open != job);
            match fs::remove_file(directory.join("output.log")) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let acknowledged = lock(&self.finished)
            .get(job)
            .is_some_and(|known| known.outcome_acknowledged);
        if age >= REQUEST_RETENTION_MS && acknowledged {
            self.forget(job);
            fs::remove_dir_all(&directory)?;
            match fs::remove_file(self.sealed_path(job)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            return Ok(false);
        }
        Ok(false)
    }

    /// Move aside a job folder that never received durable state, once no
    /// unit can still be starting it. Caller holds the job lock.
    fn quarantine_incomplete(&self, job: &str) -> io::Result<()> {
        let directory = self.directory(job);
        let age = fs::metadata(&directory)?
            .modified()?
            .elapsed()
            .unwrap_or_default();
        if age < INCOMPLETE_LAUNCH_AGE {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "job launch may still be in progress",
            ));
        }
        crate::systemd_unit::confirm_stopped_in(job, self.user_mode)?;
        let quarantine = self.config.state_root.join(QUARANTINE);
        match fs::create_dir(&quarantine) {
            Ok(()) => fs::set_permissions(&quarantine, fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        quarantine_job_files(&directory, &self.sealed_path(job), &quarantine, job)?;
        eprintln!("job {job} never received durable state; moved to quarantine");
        Ok(())
    }
}

fn quarantine_job_files(
    directory: &Path,
    spec: &Path,
    quarantine: &Path,
    job: &str,
) -> io::Result<()> {
    // Move the spec first. If that fails, the job stays visible for cleanup.
    // A retry can have no source spec if only the directory rename failed.
    match fs::rename(spec, quarantine.join(format!("{job}.json"))) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(directory, quarantine.join(job))
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    // SAFETY: libc::ucred is a plain integer struct with no invalid bit
    // patterns, so zeroing produces a valid value the kernel overwrites
    // through getsockopt below.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred is a valid, initialized ucred outliving the call and
    // len carries its size; SO_PEERCRED writes a ucred of at most that
    // size, and the reported length is validated afterwards by
    // peer_credential_error.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    crate::peer_credential_error(result, len, std::mem::size_of::<libc::ucred>())?;
    Ok(cred.uid)
}

fn read_request(stream: &mut UnixStream) -> io::Result<HelperRequestV1> {
    let mut bytes = Vec::new();
    stream.take(MAX_MESSAGE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MESSAGE {
        return Err(other("helper request too large"));
    }
    serde_json::from_slice(&bytes).map_err(other)
}

/// Send one request to the privileged helper over its local socket.
pub fn call(path: &Path, request: &HelperRequestV1) -> io::Result<HelperResponseV1> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let bytes = serde_json::to_vec(request).map_err(other)?;
    if bytes.len() as u64 > MAX_MESSAGE {
        return Err(other("helper request too large"));
    }
    stream.write_all(&bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut bytes = Vec::new();
    stream.take(MAX_RESPONSE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RESPONSE {
        return Err(other("helper response too large"));
    }
    serde_json::from_slice(&bytes).map_err(other)
}
