//! launchd service adapter. The API never owns the lifetime of a payload process.
use crate::{
    authorization::AuthorizedSubmit,
    contract::*,
    local_control::{self, ControlRequestV1 as Q, ControlResponseV1 as R},
    macos_supervisor::{self, SupervisorSpecV1, other},
    service::{ExecRuntime, error},
    spool::Spool,
    state::JobStore,
    unix_millis,
};
use async_trait::async_trait;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The launchd session a runtime's jobs run in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacosSession {
    /// The per-user `user/{uid}` domain, limited to the `Background` session
    /// type. It exists without a login, so a headless host reached over SSH
    /// can run jobs; login-keychain items are not readable there.
    Background,
    /// The account's login session: the `gui/{uid}` domain, limited to the
    /// `Aqua` session type. Jobs read the login keychain as the logged-in
    /// user does. The domain exists only while the account is logged in.
    Login,
}

impl MacosSession {
    fn domain(self, uid: libc::uid_t) -> String {
        match self {
            Self::Background => format!("user/{uid}"),
            Self::Login => format!("gui/{uid}"),
        }
    }
    fn session_type(self) -> &'static str {
        match self {
            Self::Background => "Background",
            Self::Login => "Aqua",
        }
    }
    fn unavailable_reason(self) -> &'static str {
        match self {
            Self::Background => "macOS user launchd manager is unavailable",
            Self::Login => "this account has no macOS login session; log in on this Mac",
        }
    }
}

#[derive(Clone)]
/// macOS job backend managed through launchd and durable supervisor state.
pub struct MacosRuntime {
    core: Arc<Core>,
    capabilities: TargetCapabilitiesV1,
    guarantees: GuaranteesV1,
}
struct Core {
    root: PathBuf,
    supervisor: PathBuf,
    session: MacosSession,
    domain: String,
    prefix: String,
    admission: Mutex<()>,
    /// Settled job dirs awaiting retention removal: dir name → remove_at_ms.
    /// Mirrors the `outcome-acked` marker on disk, which re-parks after a
    /// restart. Parked jobs are skipped by the periodic survey.
    parked: Mutex<BTreeMap<String, u64>>,
}

#[derive(Default)]
struct SurveyResult {
    statuses: Vec<JobStatusV1>,
    outcomes: Vec<(String, Vec<u8>)>,
    removal_timers: Vec<(String, u64)>,
}

#[derive(Debug)]
struct RuntimeFailure(ExecErrorCodeV1, String);
impl std::fmt::Display for RuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.1)
    }
}
impl std::error::Error for RuntimeFailure {}
fn runtime_failure(code: ExecErrorCodeV1, message: impl Into<String>) -> io::Error {
    io::Error::other(RuntimeFailure(code, message.into()))
}
fn failure(failure: io::Error) -> ExecErrorV1 {
    if let Some(known) = failure
        .get_ref()
        .and_then(|error| error.downcast_ref::<RuntimeFailure>())
    {
        return error(known.0, &known.1);
    }
    let (code, message) = match failure.kind() {
        io::ErrorKind::NotFound => (ExecErrorCodeV1::JobNotFound, "job was not found"),
        io::ErrorKind::InvalidInput => (ExecErrorCodeV1::InvalidArgument, "invalid job request"),
        io::ErrorKind::PermissionDenied => (
            ExecErrorCodeV1::PermissionDenied,
            "job state belongs to another account or has unsafe permissions",
        ),
        _ => (
            ExecErrorCodeV1::SupervisorUnavailable,
            "macOS job supervisor is temporarily unavailable",
        ),
    };
    error(code, message)
}
fn output_failure(error: io::Error) -> io::Error {
    let code = if error.kind() == io::ErrorKind::InvalidInput {
        ExecErrorCodeV1::InvalidArgument
    } else {
        ExecErrorCodeV1::BackendFailure
    };
    runtime_failure(code, "retained output is unavailable")
}
fn id(value: &str) -> io::Result<String> {
    crate::job_id::parse(value)
        .map(|id| id.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid job ID"))
}
fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()
}
fn launchctl_result(arguments: &[&str], capture: bool) -> io::Result<(i32, String)> {
    let mut child = Command::new("/bin/launchctl")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .spawn()?;
    let reader = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || {
            let mut text = String::new();
            stdout.take(65537).read_to_string(&mut text)?;
            if text.len() > 65536 {
                return Err(other("launchd service description exceeds size limit"));
            }
            Ok(text)
        })
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launchd operation timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = match reader {
        Some(reader) => reader
            .join()
            .map_err(|_| other("launchd description reader failed"))??,
        None => String::new(),
    };
    Ok((status.code().unwrap_or(-1), text))
}
fn launchctl(arguments: &[&str]) -> io::Result<bool> {
    launchctl_result(arguments, false).map(|(code, _)| code == 0)
}

fn owned_description(
    description: &crate::launchd::ServiceDescription,
    plist: &Path,
    supervisor: &Path,
    spec: &Path,
) -> bool {
    let (Some(program), Some(spec)) = (supervisor.to_str(), spec.to_str()) else {
        return false;
    };
    description.matches_identity(plist, supervisor, &[program, spec])
}

impl MacosRuntime {
    /// A runtime whose jobs run in the [`MacosSession::Background`] session.
    pub fn open(
        root: PathBuf,
        supervisor: PathBuf,
        capabilities: TargetCapabilitiesV1,
        guarantees: GuaranteesV1,
    ) -> io::Result<Self> {
        Self::open_in(
            root,
            supervisor,
            capabilities,
            guarantees,
            MacosSession::Background,
        )
    }
    /// A runtime whose jobs run in `session`. One root serves one session:
    /// every bootstrap, observation and removal addresses the same domain.
    pub fn open_in(
        root: PathBuf,
        supervisor: PathBuf,
        capabilities: TargetCapabilitiesV1,
        guarantees: GuaranteesV1,
        session: MacosSession,
    ) -> io::Result<Self> {
        let uid = crate::euid();
        if uid == 0 || !root.is_absolute() || !supervisor.is_absolute() {
            return Err(other(
                "macOS execution requires a non-root account and absolute paths",
            ));
        }
        if !macos_supervisor::no_resource_limits(&guarantees.resource_limits) {
            return Err(other(
                "macOS execution does not enforce CPU, memory, process or file resource limits",
            ));
        }
        let meta = fs::metadata(&supervisor)?;
        if !meta.is_file()
            || (meta.uid() != uid && meta.uid() != 0)
            || meta.mode() & 0o022 != 0
            || meta.mode() & 0o111 == 0
        {
            return Err(other(
                "supervisor must be an executable owned by this account or root and not writable by others",
            ));
        }
        if !root.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
        }
        macos_supervisor::private_directory(&root)?;
        let root = fs::canonicalize(root)?;
        if root
            .join("00000000-0000-0000-0000-000000000000/control.sock")
            .as_os_str()
            .as_bytes()
            .len()
            >= 104
        {
            return Err(other("macOS job directory is too long for a Unix socket"));
        }
        let supervisor = fs::canonicalize(supervisor)?;
        let prefix = format!(
            "dev.getaster.ax.job.{}",
            &blake3::hash(root.as_os_str().as_bytes()).to_hex()[..16]
        );
        Ok(Self {
            core: Arc::new(Core {
                root,
                supervisor,
                session,
                domain: session.domain(uid),
                prefix,
                admission: Mutex::new(()),
                parked: Mutex::new(BTreeMap::new()),
            }),
            capabilities,
            guarantees,
        })
    }
    async fn blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Arc<Core>) -> io::Result<T> + Send + 'static,
    ) -> Result<T, ExecErrorV1> {
        let core = self.core.clone();
        tokio::task::spawn_blocking(move || operation(core))
            .await
            .map_err(|_| {
                error(
                    ExecErrorCodeV1::SupervisorUnavailable,
                    "macOS execution worker unavailable",
                )
            })?
            .map_err(failure)
    }
    fn job(&self, job: &JobRefV1) -> Result<String, ExecErrorV1> {
        if job.target_id != self.capabilities.target_id {
            return Err(error(
                ExecErrorCodeV1::JobNotFound,
                "job target differs from this host",
            ));
        }
        id(&job.job_id).map_err(failure)
    }

    /// Remove a settled job directory once its retention window closes. The
    /// sleep runs outside the blocking worker so it never holds a thread.
    fn spawn_removal(&self, job: String, remove_at_ms: u64) {
        let core = self.core.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(
                remove_at_ms.saturating_sub(unix_millis()),
            ))
            .await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_dir_all(core.directory(&job));
                core.unpark(&job);
            })
            .await;
        });
    }
}
impl Core {
    fn directory(&self, job: &str) -> PathBuf {
        self.root.join(job)
    }
    fn label(&self, job: &str) -> String {
        format!("{}.{}", self.prefix, job.replace('-', ""))
    }
    fn target(&self, job: &str) -> String {
        format!("{}/{}", self.domain, self.label(job))
    }
    fn jobs(&self) -> io::Result<Vec<String>> {
        let mut jobs = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && id(name).is_ok()
            {
                jobs.push(name.to_owned());
            }
        }
        Ok(jobs)
    }

    /// The settled marker, or `None` while the job is unsettled. Written by
    /// [`Self::park_settled`] once the audit outcome is accepted, so an
    /// unacked outcome is never skipped.
    fn settled_marker(&self, job: &str) -> io::Result<Option<u64>> {
        let path = self.directory(job).join("outcome-acked");
        if !path.exists() {
            return Ok(None);
        }
        let bytes = macos_supervisor::private_file(&path, 64)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| other("settled marker is not UTF-8"))?;
        text.trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| other("settled marker is corrupt"))
    }

    fn park(&self, job: &str, remove_at_ms: u64) {
        crate::unpoisoned(self.parked.lock()).insert(job.to_owned(), remove_at_ms);
    }

    fn unpark(&self, job: &str) {
        crate::unpoisoned(self.parked.lock()).remove(job);
    }

    fn parked_until(&self, job: &str) -> Option<u64> {
        crate::unpoisoned(self.parked.lock()).get(job).copied()
    }

    /// Write the settled marker durably and park the job until its directory
    /// is due for removal. Safe to repeat: an existing marker means an
    /// earlier pass settled the job first.
    fn park_settled(&self, job: &str, store: &JobStore) -> io::Result<u64> {
        let finished_at_ms = store
            .state()
            .status
            .finished_at_ms
            .unwrap_or_else(unix_millis);
        match save(
            &self.directory(job).join("outcome-acked"),
            finished_at_ms.to_string().as_bytes(),
        ) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let remove_at = finished_at_ms.saturating_add(REQUEST_RETENTION_MS);
        self.park(job, remove_at);
        Ok(remove_at)
    }

    /// One merged pass over the job directory: live statuses for the
    /// reconcile, terminal audit outcomes for replay, and removal timers for
    /// settled jobs so later passes read nothing about them.
    fn survey_once(&self) -> io::Result<SurveyResult> {
        let mut survey = SurveyResult::default();
        for job in self.jobs()? {
            if self.parked_until(&job).is_some() {
                // Settled and armed for removal; nothing left to read.
                continue;
            }
            let directory = self.directory(&job);
            let outcome = (|| -> io::Result<Option<Vec<u8>>> {
                if let Some(finished_at_ms) = self.settled_marker(&job)? {
                    let remove_at = finished_at_ms.saturating_add(REQUEST_RETENTION_MS);
                    if unix_millis() >= remove_at {
                        fs::remove_dir_all(&directory)?;
                    } else {
                        self.park(&job, remove_at);
                        survey.removal_timers.push((job.clone(), remove_at));
                    }
                    return Ok(None);
                }
                let terminal = if directory.join("launchd-removed").is_file() {
                    // Service removal is already durable; no probe needed.
                    true
                } else {
                    let status = self.status(&job)?;
                    let terminal = status.state.is_terminal();
                    survey.statuses.push(status);
                    terminal
                };
                if !terminal {
                    return Ok(None);
                }
                let _ownership = macos_supervisor::job_lock(&directory, true)?;
                let store = JobStore::open(&directory).map_err(other)?;
                self.cleanup(&job, &store)?;
                if let Some(outcome) = &store.state().pending_audit_outcome {
                    return Ok(Some(outcome.clone()));
                }
                if unix_millis().saturating_sub(
                    store
                        .state()
                        .status
                        .finished_at_ms
                        .unwrap_or_else(unix_millis),
                ) >= REQUEST_RETENTION_MS
                {
                    drop(store);
                    fs::remove_dir_all(&directory)?;
                    return Ok(None);
                }
                let remove_at = self.park_settled(&job, &store)?;
                survey.removal_timers.push((job.clone(), remove_at));
                Ok(None)
            })();
            match outcome {
                Ok(Some(outcome)) => survey.outcomes.push((job, outcome)),
                Ok(None) => {}
                Err(error) => {
                    eprintln!("job {job} outcome unavailable; continuing audit replay: {error}")
                }
            }
        }
        Ok(survey)
    }
    fn owned_service(&self, job: &str) -> io::Result<Option<crate::launchd::ServiceDescription>> {
        let target = self.target(job);
        let (code, text) = launchctl_result(&["print", &target], true)?;
        let crate::launchd::ServiceObservation::Loaded(description) =
            crate::launchd::observe_service(Some(code), &text)?
        else {
            return Ok(None);
        };
        let directory = self.directory(job);
        if !owned_description(
            &description,
            &directory.join("job.plist"),
            &self.supervisor,
            &directory.join("spec.json"),
        ) {
            return Err(other(
                "loaded launchd job differs from this retained job; service preserved",
            ));
        }
        Ok(Some(description))
    }
    fn bootout_owned(&self, job: &str) -> io::Result<()> {
        if self.owned_service(job)?.is_none() {
            return Ok(());
        }
        if launchctl(&["bootout", &self.target(job)])? || self.owned_service(job)?.is_none() {
            Ok(())
        } else {
            Err(other("owned launchd job could not be removed"))
        }
    }
    fn quarantine_uncommitted(&self, job: &str) -> io::Result<bool> {
        let directory = self.directory(job);
        macos_supervisor::private_directory(&directory)?;
        // A sealed request or durable state may have executed; never recycle it.
        if directory.join("spec.json").exists() || directory.join("job.plist").exists() {
            return Ok(false);
        }
        let _ownership = macos_supervisor::job_lock(&directory, false)?;
        if JobStore::open(&directory).is_ok() || self.owned_service(job)?.is_some() {
            return Ok(false);
        }
        let quarantine = self.root.join("quarantine");
        match fs::DirBuilder::new().mode(0o700).create(&quarantine) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        macos_supervisor::private_directory(&quarantine)?;
        fs::rename(
            &directory,
            quarantine.join(format!("{job}-{}", uuid::Uuid::new_v4())),
        )?;
        fs::File::open(&self.root)?.sync_all()?;
        eprintln!("job {job} had no committed admission; retained in quarantine");
        Ok(true)
    }
    fn remove_service(&self, job: &str) -> io::Result<()> {
        let marker = self.directory(job).join("launchd-removed");
        if marker.exists() {
            return Ok(());
        }
        self.bootout_owned(job)?;
        match save(&marker, b"removed\n") {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn status(&self, job: &str) -> io::Result<JobStatusV1> {
        let directory = self.directory(job);
        macos_supervisor::private_directory(&directory)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let _ownership = loop {
            if let Ok(R::Status(status)) =
                local_control::call(&directory.join("control.sock"), &Q::Status)
            {
                return Ok(*status);
            }
            // Startup and shutdown briefly hold ownership without accepting
            // control requests. Retry that handoff, never open the live store.
            match macos_supervisor::job_lock(&directory, false) {
                Ok(ownership) => break ownership,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        };
        let mut store = JobStore::open(&directory).map_err(other)?;
        let status = &store.state().status;
        let abandoned = if status.state == JobStateV1::Accepted {
            // Absence can mean admission has not reached bootstrap yet. Only an
            // observed completed launch proves that this accepted start failed.
            self.owned_service(job)?.is_some_and(|description| {
                description.state.as_deref() == Some("not running")
                    && (description.last_exit_code.is_some()
                        || description.last_terminating_signal.is_some())
            })
        } else {
            !status.state.is_terminal()
        };
        if abandoned {
            // Holding the store prevents a delayed launch from starting a payload.
            self.bootout_owned(job)?;
            macos_supervisor::finish(&mut store, JobStateV1::Lost, None, None, "supervisor_lost")?;
        }
        let status = store.state().status.clone();
        if status.state.is_terminal()
            && let Err(error) = self.remove_service(job)
        {
            eprintln!("job {job} terminal state retained; launchd cleanup unresolved: {error}");
        }
        Ok(status)
    }
    fn launch(
        &self,
        request: ExecRequestV1,
        status: JobStatusV1,
        digest: [u8; 32],
    ) -> io::Result<JobStatusV1> {
        self.launch_with(request, status, digest, launchctl)
    }
    fn launch_with(
        &self,
        request: ExecRequestV1,
        status: JobStatusV1,
        digest: [u8; 32],
        launchctl: impl Fn(&[&str]) -> io::Result<bool>,
    ) -> io::Result<JobStatusV1> {
        let _admission = self
            .admission
            .lock()
            .map_err(|_| other("admission lock unavailable"))?;
        let job = id(&status.job.job_id)?;
        let directory = self.directory(&job);
        if directory.exists() {
            self.quarantine_uncommitted(&job)?;
        }
        if directory.exists() {
            // An uncertain caller retry never starts a second payload.
            let spec: SupervisorSpecV1 = serde_json::from_slice(&macos_supervisor::private_file(
                &directory.join("spec.json"),
                MAX_LOCAL_MESSAGE_BYTES as u64,
            )?)
            .map_err(other)?;
            if spec.request_digest != digest || spec.status.caller_id != status.caller_id {
                return Err(runtime_failure(
                    ExecErrorCodeV1::RequestConflict,
                    "job conflicts with retained admission",
                ));
            }
            return self.status(&job);
        }
        let mut active = 0;
        for known in self.jobs()? {
            // This marker is written only after a terminal state and service
            // removal are durable. Retained history needs no active-job probe.
            if self.directory(&known).join("launchd-removed").is_file() {
                continue;
            }
            if self.quarantine_uncommitted(&known).unwrap_or(false) {
                continue;
            }
            match self.status(&known) {
                Ok(status) if status.state.is_terminal() => {}
                _ => active += 1,
            }
        }
        if active >= crate::ledger::MAX_ACTIVE_JOBS {
            return Err(runtime_failure(
                ExecErrorCodeV1::ResourceExhausted,
                "active macOS job limit reached",
            ));
        }
        let store = JobStore::create(&directory, status.clone(), digest).map_err(other)?;
        drop(store);
        let spec = SupervisorSpecV1 {
            request,
            status: status.clone(),
            request_digest: digest,
            job_directory: directory.clone(),
            control_socket: directory.join("control.sock"),
        };
        save(
            &directory.join("spec.json"),
            &serde_json::to_vec(&spec).map_err(other)?,
        )?;
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>{}</string><key>ProgramArguments</key><array><string>{}</string><string>{}</string></array><key>LimitLoadToSessionType</key><string>{}</string><key>RunAtLoad</key><true/><key>KeepAlive</key><false/><key>ProcessType</key><string>Standard</string><key>ExitTimeOut</key><integer>5</integer><key>StandardOutPath</key><string>/dev/null</string><key>StandardErrorPath</key><string>{}</string></dict></plist>",
            xml(&self.label(&job)),
            xml(&self.supervisor.to_string_lossy()),
            xml(&directory.join("spec.json").to_string_lossy()),
            self.session.session_type(),
            xml(&directory.join("supervisor.log").to_string_lossy())
        );
        save(&directory.join("job.plist"), plist.as_bytes())?;
        save(&directory.join("supervisor.log"), b"")?;
        fs::File::open(&directory)?.sync_all()?;
        fs::File::open(&self.root)?.sync_all()?;
        match launchctl(&[
            "bootstrap",
            &self.domain,
            directory
                .join("job.plist")
                .to_str()
                .ok_or_else(|| other("job path is not UTF-8"))?,
        ]) {
            Ok(true) => Ok(status),
            _ => {
                // The service may have started before a lost bootstrap response.
                if launchctl(&["print", &self.target(&job)])? {
                    return Ok(status);
                }
                let Ok(_ownership) = macos_supervisor::job_lock(&directory, false) else {
                    return Ok(status);
                };
                match JobStore::open(&directory) {
                    Ok(mut store) => {
                        // Only an untouched admission can be rejected here. A
                        // helper may have finished before both observations failed.
                        if store.state().status.state != JobStateV1::Accepted {
                            return Ok(store.state().status.clone());
                        }
                        macos_supervisor::finish(
                            &mut store,
                            JobStateV1::Failed,
                            None,
                            None,
                            "launchd_unavailable",
                        )?;
                        Ok(store.state().status.clone())
                    }
                    Err(_) => Ok(status),
                }
            }
        }
    }
    fn output(&self, job: &str, cursor: u64, max_bytes: u32) -> io::Result<OutputPageV1> {
        let directory = self.directory(job);
        macos_supervisor::private_directory(&directory)?;
        if !(crate::spool::MAX_FRAME_BYTES as u32..=MAX_PAGE_BYTES).contains(&max_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output page size outside v1 bounds",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            match local_control::call(
                &directory.join("control.sock"),
                &Q::Output { cursor, max_bytes },
            ) {
                Ok(R::Output(page)) => return Ok(page),
                Ok(R::Error(error)) => return Err(runtime_failure(error.code, error.safe_message)),
                _ => {}
            }
            let status = self.status(job)?;
            if status.state.is_terminal() {
                break status;
            }
            if matches!(status.state, JobStateV1::Accepted | JobStateV1::Starting)
                && status.output_cursor == 0
            {
                if cursor != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "future output cursor",
                    ));
                }
                return Ok(OutputPageV1 {
                    chunks: Vec::new(),
                    next_cursor: 0,
                    truncated: false,
                    eof: false,
                });
            }
            if Instant::now() >= deadline {
                return Err(other("supervisor output is temporarily unavailable"));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if unix_millis().saturating_sub(status.finished_at_ms.unwrap_or(0)) >= OUTPUT_RETENTION_MS {
            return Err(runtime_failure(
                ExecErrorCodeV1::OutputExpired,
                "job output expired",
            ));
        }
        let _ownership = macos_supervisor::job_lock(&directory, true)?;
        let store = JobStore::open(&directory).map_err(other)?;
        let mut spool = Spool::open(
            &directory.join("output.log"),
            status.output_cursor,
            MAX_OUTPUT_BYTES,
        )
        .map_err(output_failure)?;
        spool.restore_truncated(store.state().output_truncated);
        spool.page(cursor, max_bytes, true).map_err(output_failure)
    }
    fn cancel(&self, job: &str, grace_ms: Option<u32>) -> io::Result<CancelReceiptV1> {
        if grace_ms.is_some_and(|ms| ms > MAX_CANCEL_GRACE_MS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cancel grace exceeds limit",
            ));
        }
        let directory = self.directory(job);
        macos_supervisor::private_directory(&directory)?;
        if let Ok(R::Cancel(receipt)) =
            local_control::call(&directory.join("control.sock"), &Q::Cancel { grace_ms })
        {
            return Ok(receipt);
        }
        let status = self.status(job)?;
        if status.state.is_terminal() {
            Ok(CancelReceiptV1 {
                job: status.job,
                accepted_at_ms: unix_millis(),
                already_terminal: true,
            })
        } else {
            Err(other("supervisor is still starting; retry cancellation"))
        }
    }
    fn cleanup(&self, job: &str, store: &JobStore) -> io::Result<()> {
        let status = &store.state().status;
        if !status.state.is_terminal() {
            return Ok(());
        }
        let age = unix_millis().saturating_sub(status.finished_at_ms.unwrap_or_else(unix_millis));
        if age >= OUTPUT_RETENTION_MS {
            match fs::remove_file(self.directory(job).join("output.log")) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
#[async_trait]
impl ExecRuntime for MacosRuntime {
    async fn capabilities(&self) -> Result<TargetCapabilitiesV1, ExecErrorV1> {
        let mut caps = self.capabilities.clone();
        caps.backend_ready = self
            .blocking(|core| launchctl(&["print", &core.domain]))
            .await
            .unwrap_or(false);
        caps.adapters.retain(|adapter| adapter != "push-watch");
        caps.unavailable_reason =
            (!caps.backend_ready).then(|| self.core.session.unavailable_reason().into());
        Ok(caps)
    }
    async fn launch(
        &self,
        request: ExecRequestV1,
        authorized: AuthorizedSubmit,
        job_id: String,
        digest: [u8; 32],
        caller: String,
        accepted_at_ms: u64,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        request.validate()?;
        if Path::new(&request.cwd) != authorized.cwd
            || request.target_id != self.capabilities.target_id
            || request.canonical_digest(&authorized.profile)? != digest
        {
            return Err(ExecErrorV1::invalid("job differs from admitted request"));
        }
        let mut guarantees = self.guarantees.clone();
        guarantees.profile = authorized.profile;
        let status = JobStatusV1 {
            job: JobRefV1 {
                job_id,
                target_id: request.target_id.clone(),
            },
            state: JobStateV1::Accepted,
            caller_id: caller,
            principal_id: request
                .on_behalf_of
                .as_ref()
                .map(|value| value.principal.clone()),
            resolved_target: request.target_id.clone(),
            execution_identity: authorized.account_alias,
            accepted_at_ms,
            started_at_ms: None,
            finished_at_ms: None,
            exit_code: None,
            signal: None,
            reason_code: None,
            output_cursor: 0,
            guarantees,
        };
        self.blocking(move |core| core.launch(request, status, digest))
            .await
    }
    async fn status(&self, job: &JobRefV1) -> Result<JobStatusV1, ExecErrorV1> {
        let job = self.job(job)?;
        self.blocking(move |core| core.status(&job)).await
    }
    async fn output(&self, request: &OutputRequestV1) -> Result<OutputPageV1, ExecErrorV1> {
        let job = self.job(&request.job)?;
        let (cursor, max_bytes) = (request.cursor, request.max_bytes);
        self.blocking(move |core| core.output(&job, cursor, max_bytes))
            .await
    }
    async fn cancel(&self, request: &CancelRequestV1) -> Result<CancelReceiptV1, ExecErrorV1> {
        let job = self.job(&request.job)?;
        let grace = request.grace_ms;
        self.blocking(move |core| core.cancel(&job, grace)).await
    }
    async fn survey(&self) -> Result<(Vec<JobStatusV1>, Vec<(String, Vec<u8>)>), ExecErrorV1> {
        let survey = self.blocking(move |core| core.survey_once()).await?;
        for (job, remove_at_ms) in survey.removal_timers {
            self.spawn_removal(job, remove_at_ms);
        }
        Ok((survey.statuses, survey.outcomes))
    }

    async fn ack_outcome(&self, job_id: &str) -> Result<(), ExecErrorV1> {
        let job = id(job_id).map_err(failure)?;
        let remove_at_ms = self
            .blocking({
                let job = job.clone();
                move |core| {
                    if !core.directory(&job).join("launchd-removed").is_file() {
                        core.status(&job)?;
                    }
                    let _ownership = macos_supervisor::job_lock(&core.directory(&job), true)?;
                    let mut store = JobStore::open(&core.directory(&job)).map_err(other)?;
                    store.mark_audit_outcome_submitted().map_err(other)?;
                    core.park_settled(&job, &store)
                }
            })
            .await?;
        self.spawn_removal(job, remove_at_ms);
        Ok(())
    }

    async fn supervisor_loaded(&self, job: &JobRefV1) -> Result<bool, ExecErrorV1> {
        let job = self.job(job)?;
        self.blocking(move |core| core.owned_service(&job).map(|service| service.is_some()))
            .await
    }
}
