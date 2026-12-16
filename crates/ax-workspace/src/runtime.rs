//! Exec runtime decorator for host-authorized, verified workspaces.
//!
//! `prepare` is a trusted local handoff, not a wire API. The host must authorize
//! the transfer separately and call `reconcile` even when no client is waiting.
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};

use aster_exec::{
    authorization::{AuthorizedSubmit, LocalCeilingV1},
    contract::*,
    policy::ExecGrantV1,
    service::{ExecRuntime, error},
};
use async_trait::async_trait;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, backends::FileBackend};
use serde::{Deserialize, Serialize};

use crate::{ActiveWorkspace, Error, ReadyWorkspace, Result};

const BINDINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("workspace_requests_v1");

#[derive(Clone, Serialize, Deserialize, PartialEq)]
struct Binding {
    request: ExecRequestV1,
    caller: String,
    transfer_id: String,
    manifest_digest: [u8; 32],
    destination: String,
    journal: std::path::PathBuf,
    job: Option<JobRefV1>,
    released: bool,
}

/// Workspace readiness retained by the runtime until the matching Exec launch.
pub enum PreparedWorkspace {
    /// Verified finite workspace with native readiness ownership.
    Retained(Box<ReadyWorkspace>),
    #[cfg(unix)]
    /// Verified live workspace whose directory identity is rechecked at launch.
    Live(Box<crate::live::LiveReady>),
}
impl From<ReadyWorkspace> for PreparedWorkspace {
    fn from(value: ReadyWorkspace) -> Self {
        Self::Retained(Box::new(value))
    }
}
#[cfg(unix)]
impl From<crate::live::LiveReady> for PreparedWorkspace {
    fn from(value: crate::live::LiveReady) -> Self {
        Self::Live(Box::new(value))
    }
}
impl PreparedWorkspace {
    fn destination(&self) -> &str {
        match self {
            Self::Retained(r) => &r.receipt.destination,
            #[cfg(unix)]
            Self::Live(r) => &r.destination,
        }
    }
    fn receiver(&self) -> &str {
        match self {
            Self::Retained(r) => &r.receipt.receiver_node_id,
            #[cfg(unix)]
            Self::Live(r) => &r.receiver,
        }
    }
    fn transfer_id(&self) -> String {
        match self {
            Self::Retained(r) => r.receipt.transfer_id.clone(),
            #[cfg(unix)]
            Self::Live(r) => uuid::Uuid::from_bytes(r.reference.operation).to_string(),
        }
    }
    fn digest(&self) -> [u8; 32] {
        match self {
            Self::Retained(r) => r.receipt.manifest_digest,
            #[cfg(unix)]
            Self::Live(r) => r.reference.request_digest,
        }
    }
    fn journal(&self) -> &crate::ExecutionJournal {
        match self {
            Self::Retained(r) => &r.journal,
            #[cfg(unix)]
            Self::Live(r) => &r.journal,
        }
    }
    fn bind_job(self, job: JobRefV1, caller: String) -> Result<RunningWorkspace> {
        match self {
            Self::Retained(r) => Ok(RunningWorkspace::Retained(Box::new(
                (*r).bind_job(job, caller)?,
            ))),
            #[cfg(unix)]
            Self::Live(r) => {
                r.root.validate()?;
                if job.target_id != r.receiver {
                    return Err(Error::WrongJobTarget);
                }
                Ok(RunningWorkspace::Retained(Box::new(
                    r.outcome.bind_job(job, caller)?,
                )))
            }
        }
    }
}
enum RunningWorkspace {
    Retained(Box<ActiveWorkspace>),
}
impl RunningWorkspace {
    fn cancelled(&self) -> bool {
        match self {
            Self::Retained(r) => r.cancelled(),
        }
    }
    fn observe(&self, status: &JobStatusV1) -> Result<()> {
        match self {
            Self::Retained(r) => {
                r.observe(status)?;
            }
        }
        Ok(())
    }
}

struct Owners {
    database: Database,
    database_path: std::path::PathBuf,
    ready: BTreeMap<String, PreparedWorkspace>,
    active: BTreeMap<String, RunningWorkspace>,
}

impl Owners {
    fn read(&self, key: &str) -> Result<Option<Binding>> {
        let tx = self.database.begin_read().map_err(Error::database)?;
        let table = tx.open_table(BINDINGS).map_err(Error::database)?;
        table
            .get(key)
            .map_err(Error::database)?
            .map(|bytes| serde_json::from_slice(bytes.value()).map_err(Into::into))
            .transpose()
    }

    fn write(&self, key: &str, binding: &Binding) -> Result<()> {
        let bytes = serde_json::to_vec(binding)?;
        let tx = self.database.begin_write().map_err(Error::database)?;
        tx.open_table(BINDINGS)
            .map_err(Error::database)?
            .insert(key, bytes.as_slice())
            .map_err(Error::database)?;
        tx.commit().map_err(Error::database)?;
        Ok(())
    }

    fn bound(&self) -> Result<Vec<(String, Binding)>> {
        let tx = self.database.begin_read().map_err(Error::database)?;
        let table = tx.open_table(BINDINGS).map_err(Error::database)?;
        let mut result = Vec::new();
        for row in table.iter().map_err(Error::database)? {
            let (key, bytes) = row.map_err(Error::database)?;
            let binding: Binding = serde_json::from_slice(bytes.value())?;
            if binding.job.is_some() && !binding.released {
                result.push((key.value().to_owned(), binding));
            }
        }
        Ok(result)
    }
}

/// Exec runtime wrapper that binds prepared workspaces to exact requests and
/// releases workspace ownership after authoritative terminal observation.
pub struct WorkspaceRuntime {
    inner: Arc<dyn ExecRuntime>,
    owners: Arc<Mutex<Owners>>,
    journal: crate::ExecutionJournal,
}

impl WorkspaceRuntime {
    /// `database` is private host state outside every payload directory.
    pub fn open(
        inner: Arc<dyn ExecRuntime>,
        database: &Path,
        journal: crate::ExecutionJournal,
    ) -> Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(database)?;
        if !file.metadata()?.is_file() {
            return Err(Error::State("workspace journal must be a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            if !(metadata.mode() & 0o077 == 0 && metadata.uid() == aster_exec::euid()) {
                return Err(Error::State(
                    "workspace journal must be private and owned by this host account",
                ));
            }
        }
        let database_path = database.canonicalize()?;
        let database = Database::builder()
            .create_with_backend(FileBackend::new(file).map_err(Error::database)?)
            .map_err(Error::database)?;
        let tx = database.begin_write().map_err(Error::database)?;
        tx.open_table(BINDINGS).map_err(Error::database)?;
        tx.commit().map_err(Error::database)?;
        Ok(Self {
            inner,
            journal,
            owners: Arc::new(Mutex::new(Owners {
                database,
                database_path,
                ready: BTreeMap::new(),
                active: BTreeMap::new(),
            })),
        })
    }

    /// Journal used for workspace ownership and restart recovery.
    pub fn execution_journal(&self) -> crate::ExecutionJournal {
        self.journal.clone()
    }

    async fn blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Owners) -> Result<T> + Send + 'static,
    ) -> Result<T, ExecErrorV1> {
        let owners = self.owners.clone();
        tokio::task::spawn_blocking(move || {
            let mut owners = owners
                .lock()
                .map_err(|_| Error::State("workspace state poisoned"))?;
            operation(&mut owners)
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())
    }

    /// Retain a verified directory for this exact direct caller and request.
    /// Default timeout, profile and output limits are still resolved by Exec.
    pub async fn prepare(
        &self,
        caller: String,
        request: ExecRequestV1,
        ready: impl Into<PreparedWorkspace>,
    ) -> Result<(), ExecErrorV1> {
        let ready = ready.into();
        request.validate()?;
        if aster_exec::policy::parse_node_id(&caller).is_none()
            || request.on_behalf_of.is_some()
            || request.cwd != ready.destination()
            || request.target_id != ready.receiver()
        {
            return Err(ExecErrorV1::invalid(
                "workspace caller, cwd or target does not match",
            ));
        }
        let journal = self.journal.clone();
        self.blocking(move |owners| {
            if owners.database_path.starts_with(ready.destination()) {
                return Err(Error::State(
                    "workspace journal must be outside payload directory",
                ));
            }
            if journal.state_dir() != ready.journal().state_dir() {
                return Err(Error::State(
                    "workspace belongs to another execution journal",
                ));
            }
            let key = key(&caller, &request);
            let binding = Binding {
                request,
                caller,
                transfer_id: ready.transfer_id(),
                manifest_digest: ready.digest(),
                destination: ready.destination().to_owned(),
                journal: ready.journal().state_dir().to_path_buf(),
                job: None,
                released: false,
            };
            if let Some(old) = owners.read(&key)?
                && old != binding
            {
                return Err(Error::State(
                    "request already bound to other inputs or a job",
                ));
            }
            if owners.ready.contains_key(&key) {
                return Err(Error::State("workspace already retained"));
            }
            owners.write(&key, &binding)?;
            owners.ready.insert(key, ready);
            Ok(())
        })
        .await
    }

    /// Poll the exact retained jobs, including terminal jobs omitted by a live
    /// job listing. No observation error, Lost state or cancel receipt releases
    /// a directory. A missing prepared owner after restart refuses launch.
    pub async fn reconcile(&self) -> Result<(), ExecErrorV1> {
        let bindings = self.blocking(|owners| owners.bound()).await?;
        let mut failure = None;
        for (key, binding) in bindings {
            let job = binding.job.as_ref().expect("bound job");
            let withdrawn = self
                .blocking({
                    let key = key.clone();
                    move |owners| {
                        Ok(owners
                            .active
                            .get(&key)
                            .is_some_and(RunningWorkspace::cancelled))
                    }
                })
                .await?;
            if withdrawn
                && let Err(error) = self
                    .inner
                    .cancel(&CancelRequestV1 {
                        job: job.clone(),
                        grace_ms: Some(0),
                    })
                    .await
            {
                failure = Some(error);
            }
            match self.inner.status(job).await {
                Ok(status) => {
                    if let Err(error) = self.observe(status).await {
                        failure = Some(error);
                    }
                }
                Err(error) => failure = Some(error),
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn observe(&self, status: JobStatusV1) -> Result<(), ExecErrorV1> {
        let journal = self.journal.clone();
        self.blocking(move |owners| {
            for (key, mut binding) in owners.bound()? {
                if binding.job.as_ref() != Some(&status.job) {
                    continue;
                }
                if !(status.caller_id == binding.caller
                    && status.principal_id.is_none()
                    && status.resolved_target == binding.request.target_id)
                {
                    return Err(Error::State(
                        "supervisor status differs from workspace owner",
                    ));
                }
                if !status.state.is_terminal() || status.state == JobStateV1::Lost {
                    continue;
                }
                if let Some(active) = owners.active.get(&key) {
                    active.observe(&status)?;
                } else {
                    if binding.journal != journal.state_dir() {
                        return Err(Error::State(
                            "workspace recovery journal differs from configured state",
                        ));
                    }
                    journal.recover_after_job_terminal(
                        Path::new(&binding.destination),
                        &binding.transfer_id,
                        &status.job.job_id,
                    )?;
                }
                binding.released = true;
                owners.write(&key, &binding)?;
                owners.active.remove(&key);
            }
            Ok(())
        })
        .await
    }
}

fn key(caller: &str, request: &ExecRequestV1) -> String {
    format!("{caller}/{}/{}", request.target_id, request.request_id)
}

fn unavailable() -> ExecErrorV1 {
    error(
        ExecErrorCodeV1::SupervisorUnavailable,
        "workspace ownership is unresolved; inspect the original request and job",
    )
}

#[async_trait]
impl ExecRuntime for WorkspaceRuntime {
    async fn authorize_submit(
        &self,
        ceiling: &LocalCeilingV1,
        caller: &str,
        grant: &ExecGrantV1,
        request: &ExecRequestV1,
    ) -> Result<AuthorizedSubmit, ExecErrorV1> {
        let authorized = self
            .inner
            .authorize_submit(ceiling, caller, grant, request)
            .await?;
        let matches = self
            .blocking({
                let request = request.clone();
                let caller = caller.to_owned();
                move |owners| {
                    Ok(owners
                        .read(&key(&caller, &request))?
                        .is_none_or(|binding| binding.request == request))
                }
            })
            .await?;
        if !matches {
            return Err(ExecErrorV1::invalid(
                "request changed after workspace preparation",
            ));
        }
        Ok(authorized)
    }

    async fn capabilities(&self) -> Result<TargetCapabilitiesV1, ExecErrorV1> {
        self.inner.capabilities().await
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
        let job = JobRefV1 {
            job_id: job_id.clone(),
            target_id: request.target_id.clone(),
        };
        let previous = self
            .blocking({
                let caller = caller.clone();
                let request = request.clone();
                let authorized = authorized.clone();
                let job = job.clone();
                move |owners| {
                    let key = key(&caller, &request);
                    let Some(mut binding) = owners.read(&key)? else {
                        return Ok(false);
                    };
                    let mut expected = binding.request.clone();
                    expected.cwd = authorized.cwd.to_string_lossy().into_owned();
                    expected.profile = Some(authorized.profile.clone());
                    expected.execution_timeout_ms = authorized.timeout_ms;
                    expected.output_limit_bytes = Some(authorized.output_limit_bytes);
                    if !(request.cwd == binding.destination
                        && request.on_behalf_of.is_none()
                        && authorized.cwd == Path::new(&binding.destination)
                        && binding
                            .request
                            .profile
                            .as_ref()
                            .is_none_or(|profile| profile == &authorized.profile)
                        && binding
                            .request
                            .execution_timeout_ms
                            .is_none_or(|timeout| Some(timeout) == authorized.timeout_ms)
                        && binding
                            .request
                            .output_limit_bytes
                            .is_none_or(|limit| limit == authorized.output_limit_bytes)
                        && expected
                            .canonical_digest(&authorized.profile)
                            .map_err(|_| Error::State("invalid request"))?
                            == digest
                        && request
                            .canonical_digest(&authorized.profile)
                            .map_err(|_| Error::State("invalid request"))?
                            == digest)
                    {
                        return Err(Error::State("workspace request changed after preparation"));
                    }
                    if let Some(previous) = &binding.job {
                        if previous != &job {
                            return Err(Error::State("workspace already names another job"));
                        }
                        return Ok(true);
                    }
                    if !owners.ready.contains_key(&key) {
                        return Err(Error::State("prepared workspace unavailable after restart"));
                    }
                    binding.job = Some(job.clone());
                    // Journal first. Any interruption after this point is an
                    // uncertain launch, never permission to launch a second job.
                    owners.write(&key, &binding)?;
                    let ready = owners.ready.remove(&key).expect("checked owner");
                    let active = ready.bind_job(job, caller)?;
                    owners.active.insert(key, active);
                    Ok(false)
                }
            })
            .await?;
        if previous {
            return self.status(&job).await;
        }
        // An error here can mean the supervisor accepted the job. Keep both
        // the durable binding and the in-memory directory owner.
        let status = self
            .inner
            .launch(request, authorized, job_id, digest, caller, accepted_at_ms)
            .await?;
        if status.job != job {
            return Err(unavailable());
        }
        self.observe(status.clone()).await?;
        Ok(status)
    }

    async fn status(&self, job: &JobRefV1) -> Result<JobStatusV1, ExecErrorV1> {
        let status = self.inner.status(job).await?;
        if &status.job != job {
            return Err(unavailable());
        }
        self.observe(status.clone()).await?;
        Ok(status)
    }
    async fn subscribe(
        &self,
        job: &JobRefV1,
    ) -> Result<Option<Box<dyn aster_exec::service::RuntimeChanges>>, ExecErrorV1> {
        self.inner.subscribe(job).await
    }
    async fn output(&self, request: &OutputRequestV1) -> Result<OutputPageV1, ExecErrorV1> {
        self.inner.output(request).await
    }
    async fn cancel(&self, request: &CancelRequestV1) -> Result<CancelReceiptV1, ExecErrorV1> {
        self.inner.cancel(request).await
    }
    async fn survey(&self) -> Result<(Vec<JobStatusV1>, Vec<(String, Vec<u8>)>), ExecErrorV1> {
        self.reconcile().await?;
        self.inner.survey().await
    }
    async fn ack_outcome(&self, job_id: &str) -> Result<(), ExecErrorV1> {
        self.inner.ack_outcome(job_id).await
    }
}
