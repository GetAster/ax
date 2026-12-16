#![deny(missing_docs)]
//! Host authorization and durable Exec ownership over public native transfer owners.
use aster_exec::contract::{JobRefV1, JobStateV1, JobStatusV1};
pub use ax_runtime::{sdk, transfer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;
mod capacity;
mod error;
pub use error::{Error, Result};
pub mod direct;
pub mod live;
pub mod runtime;
pub use capacity::{HostCapacity, VolumeCapacity};

/// An exact reference authorized by the host, never authority obtained by decoding.
#[derive(Clone)]
pub struct PublishedInput {
    id: Uuid,
    reference: Value,
}
impl PublishedInput {
    /// Bind a host-authorized finite manifest to its transfer operation ID.
    pub fn from_authorized_manifest(id: Uuid, manifest: String) -> Self {
        Self {
            id,
            reference: serde_json::json!({"kind":"finite", "operation":id.to_string(), "manifest":manifest}),
        }
    }
    /// Retain an already-authorized native reference for the given operation.
    pub fn from_authorized_reference(id: Uuid, reference: Value) -> Self {
        Self { id, reference }
    }
    /// Operation ID used for transfer authorization and recovery.
    pub fn id(&self) -> Uuid {
        self.id
    }
    /// Native reference passed unchanged to the receiver.
    pub fn reference(&self) -> &Value {
        &self.reference
    }
}

/// The journal owner and its private host path travel together through recovery.
#[derive(Clone)]
pub struct ExecutionJournal {
    native: transfer::Journal,
    context: transfer::Context,
    path: PathBuf,
}
impl ExecutionJournal {
    /// Blocking native open; callers on an executor must use its blocking pool.
    pub fn open(context: &transfer::Context, path: &Path) -> Result<Self> {
        let native = context
            .journal(path.to_str().ok_or(Error::NonUtf8Path("journal"))?)?
            .wait()?;
        Ok(Self {
            native,
            context: context.clone(),
            path: path.canonicalize()?,
        })
    }
    /// Canonical state directory containing the native journal.
    pub fn state_dir(&self) -> &Path {
        &self.path
    }
    /// Native journal handle used by the transfer receiver.
    pub fn native(&self) -> &transfer::Journal {
        &self.native
    }
    /// Native context that owns the journal handle.
    pub fn context(&self) -> &transfer::Context {
        &self.context
    }
    /// Release the journal's ownership when the bound job is known terminal.
    /// This may block on native I/O.
    pub fn recover_after_job_terminal(
        &self,
        destination: &Path,
        operation: &str,
        job_id: &str,
    ) -> Result<()> {
        self.native
            .recover(
                destination
                    .to_str()
                    .ok_or(Error::NonUtf8Path("destination"))?,
                operation,
                job_id,
            )?
            .wait()?;
        Ok(())
    }
}

/// Evidence that the authorized receiver verified a completed transfer.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CompletionReceipt {
    /// ID of the transfer operation.
    pub transfer_id: String,
    /// Verified destination path on the receiving host.
    pub destination: String,
    /// Identity of the node that received the workspace.
    pub receiver_node_id: String,
    /// Digest of the verified manifest.
    #[serde(default)]
    pub manifest_digest: [u8; 32],
    /// Digest binding the receipt to the authorized request.
    #[serde(default)]
    pub request_digest: [u8; 32],
    /// Number of destination paths verified by the receiver.
    #[serde(default)]
    pub paths_verified: u64,
    /// Number of content bytes verified by the receiver.
    #[serde(default)]
    pub bytes_verified: u64,
}
/// Content verification work performed during inventory of the destination.
#[derive(Clone, Copy, Serialize)]
pub struct InventoryScanStats {
    /// Number of content digests reused from the inventory.
    pub content_digests_reused: u64,
    /// Number of files hashed during this scan.
    pub content_files_hashed: u64,
}

/// A verified workspace still held by its native readiness lease.
pub struct ReadyWorkspace {
    native: transfer::Ready,
    receipt: CompletionReceipt,
    stats: Value,
    cancellation: transfer::Cancellation,
    withdrawn: Arc<AtomicBool>,
    journal: ExecutionJournal,
}
impl ReadyWorkspace {
    /// Verified receipt for this workspace.
    pub fn receipt(&self) -> &CompletionReceipt {
        &self.receipt
    }
    /// Native transfer metrics, whose fields depend on the transfer mode.
    pub fn stats(&self) -> &Value {
        &self.stats
    }
    /// Planning time in microseconds when reported by the receiver.
    pub fn planning_us(&self) -> Option<u64> {
        self.stats.get("planning_us").and_then(Value::as_u64)
    }
    /// Destination inventory counts when reported by the receiver.
    pub fn inventory_stats(&self) -> Option<InventoryScanStats> {
        self.stats
            .get("content_digests_reused")
            .and_then(Value::as_u64)
            .map(|content_digests_reused| InventoryScanStats {
                content_digests_reused,
                content_files_hashed: self.stats["content_files_hashed"].as_u64().unwrap_or(0),
            })
    }
    /// Shared flag set when the workspace authority is withdrawn.
    pub fn cancellation_flag(&self) -> Arc<AtomicBool> {
        self.withdrawn.clone()
    }
    /// Journal whose lease prevents another operation from taking the workspace.
    pub fn journal(&self) -> &ExecutionJournal {
        &self.journal
    }
    /// Bind the lease to the job and authenticated caller on the verified runner.
    pub fn bind_job(self, job: JobRefV1, caller: String) -> Result<ActiveWorkspace> {
        if Uuid::parse_str(&job.job_id).is_err() || caller.is_empty() {
            return Err(Error::InvalidJobBinding);
        }
        if job.target_id != self.receipt.receiver_node_id {
            return Err(Error::WrongJobTarget);
        }
        if self.withdrawn.load(Ordering::Acquire) {
            return Err(Error::Withdrawn);
        }
        self.native.bind_job(&job.job_id)?.wait()?;
        Ok(ActiveWorkspace {
            ready: self,
            job,
            caller,
        })
    }
    /// Tell the native journal that the bound job is terminal.
    pub fn job_terminal(&self, job: &str) -> Result<()> {
        self.native.job_terminal(job)?.wait()?;
        Ok(())
    }
    /// Mark the local authority withdrawn and signal native cancellation.
    pub fn withdraw(&self) -> Result<()> {
        self.withdrawn.store(true, Ordering::Release);
        self.cancellation.cancel()?;
        Ok(())
    }
}
/// A ready workspace bound to one specific execution job and caller.
pub struct ActiveWorkspace {
    ready: ReadyWorkspace,
    job: JobRefV1,
    caller: String,
}
impl ActiveWorkspace {
    /// Release workspace ownership on an authoritative terminal result.
    /// A nonterminal or lost status leaves the journal lease in place.
    pub fn observe(&self, status: &JobStatusV1) -> Result<bool> {
        if status.job != self.job
            || status.caller_id != self.caller
            || status.resolved_target != self.job.target_id
        {
            return Err(Error::StatusMismatch);
        }
        if !status.state.is_terminal() || status.state == JobStateV1::Lost {
            return Ok(false);
        }
        self.ready.job_terminal(&self.job.job_id)?;
        Ok(true)
    }
    /// Whether the workspace authority was withdrawn locally.
    pub fn cancelled(&self) -> bool {
        self.ready.withdrawn.load(Ordering::Acquire)
    }
}

/// Native work and its gate callbacks run off the asynchronous executor.
pub async fn wait<T: Send + 'static>(operation: transfer::Operation<T>) -> Result<T> {
    Ok(tokio::task::spawn_blocking(move || operation.wait()).await??)
}
