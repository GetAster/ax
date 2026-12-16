//! Per-profile job history. A broker retains the connection; offline reads use a short-lived owner.
mod database;
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_exec_client::{ExecRequestV1, JobRefV1, JobStatusV1};
use database::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::PathBuf, sync::mpsc, time::Duration};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub caller: String,
    pub node: String,
    pub local_cwd: PathBuf,
    #[serde(default)]
    pub origin: Option<crate::origin::Origin>,
    pub request: ExecRequestV1,
    pub created_at_ms: u64,
    pub retry_until_ms: Option<u64>,
    pub job: Option<JobRefV1>,
    pub status: Option<JobStatusV1>,
    pub observed_at_ms: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Command {
    Reserve {
        entry: Box<Entry>,
    },
    Horizon {
        id: String,
        until_ms: u64,
    },
    Get {
        id: String,
    },
    Attach {
        id: String,
        job: JobRefV1,
    },
    Observe {
        caller: String,
        node: String,
        status: Box<JobStatusV1>,
        at_ms: u64,
    },
    List {
        caller: String,
        cwd: Option<PathBuf>,
        job_id: Option<String>,
    },
}
pub(crate) fn key(entry: &Entry) -> String {
    format!(
        "{}/{}/{}",
        entry.caller, entry.node, entry.request.request_id
    )
}
fn unavailable(message: &str) -> Error {
    Error::new(ErrorKind::Unavailable, message)
}

pub(crate) fn path(ctx: &Ctx) -> Result<PathBuf> {
    let profile = aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    Ok(ctx
        .home
        .join("exec-jobs")
        .join(profile)
        .join("jobs.sqlite3"))
}
pub(crate) fn exists(ctx: &Ctx) -> Result<bool> {
    Ok(path(ctx)?.exists())
}

type Message = (Command, mpsc::SyncSender<Result<Value>>);
pub(crate) struct Journal {
    sender: Option<mpsc::SyncSender<Message>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Journal {
    pub(crate) fn open(ctx: &Ctx) -> Result<Self> {
        let ctx = ctx.clone();
        let (sender, receiver) = mpsc::sync_channel::<Message>(64);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("ax-job-journal".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(error) => {
                        let _ = ready.send(Err(Error::from(error)));
                        return;
                    }
                };
                let mut store = match runtime.block_on(Store::open(&ctx)) {
                    Ok(store) => {
                        let _ = ready.send(Ok(()));
                        store
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                while let Ok((command, reply)) = receiver.recv() {
                    let _ = reply.send(runtime.block_on(store.execute(command)));
                }
            })?;
        Self::await_startup(sender, started, worker)
    }

    fn await_startup(
        sender: mpsc::SyncSender<Message>,
        started: mpsc::Receiver<Result<()>>,
        worker: std::thread::JoinHandle<()>,
    ) -> Result<Self> {
        let error = match started.recv() {
            Ok(Ok(())) => {
                return Ok(Self {
                    sender: Some(sender),
                    worker: Some(worker),
                });
            }
            Ok(Err(error)) => error,
            Err(_) => unavailable("job journal worker stopped during startup"),
        };
        worker
            .join()
            .map_err(|_| unavailable("job journal worker panicked during startup"))?;
        Err(error)
    }
    pub(crate) fn execute(&self, command: Command) -> Result<Value> {
        let (reply, result) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .unwrap()
            .send((command, reply))
            .map_err(|_| unavailable("job journal worker stopped"))?;
        result.recv_timeout(Duration::from_secs(15)).map_err(|_| {
            unavailable("job journal response timed out; reconcile the recorded request")
        })?
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            tracing::error!(target: "aster::exec", "job journal worker panicked");
        }
    }
}
