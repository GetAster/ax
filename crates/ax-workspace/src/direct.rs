//! Receives over the exact authenticated connection retained by the host.
use crate::{
    Error, ExecutionJournal, HostCapacity, PublishedInput, ReadyWorkspace, Result, sdk, transfer,
};
use sdk::composition::{with_caller_channel, with_connection};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// Completion requirements passed to the native workspace receiver.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiveDurability {
    /// Copied content can be reconstructed from the source if required.
    Reconstructible,
    /// Require durable materialization before reporting readiness.
    Durable,
}
/// Shared receive counters that can be read while the worker is running.
#[derive(Clone, Default)]
pub struct Metrics(Arc<MetricValues>);
#[derive(Default)]
struct MetricValues {
    payload: AtomicU64,
    reused: AtomicU64,
    progress: Mutex<Option<(String, u64, u64)>>,
}
impl Metrics {
    /// Logical progress counters belong to one phase and may reset at its end.
    pub fn progress(&self) -> Option<(String, u64, u64)> {
        self.0
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Most recently reported native phase, if any.
    pub fn phase(&self) -> Option<String> {
        self.0
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|value| value.0.clone())
    }
    /// Logical bytes completed in the current phase, or zero before progress.
    pub fn bytes_done(&self) -> u64 {
        self.0
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |value| value.1)
    }
    /// Logical byte target of the current phase, or zero before progress.
    pub fn bytes_total(&self) -> u64 {
        self.0
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |value| value.2)
    }
    /// Payload bytes reported as fetched by the receiver.
    pub fn payload_bytes(&self) -> u64 {
        self.0.payload.load(Ordering::Acquire)
    }
    /// Content bytes reused from the destination or local store.
    pub fn reused_bytes(&self) -> u64 {
        self.0.reused.load(Ordering::Acquire)
    }
}
/// Destination and retained native resources for one receive.
pub struct ReceivePaths {
    /// Destination directory to verify and materialize.
    pub destination: PathBuf,
    /// Ownership journal used to recover or bind the verified directory.
    pub journal: ExecutionJournal,
    /// Path for the host-owned destination inventory.
    pub inventory: PathBuf,
    /// Native receiver prepared for that destination.
    pub receiver: transfer::Receiver,
}
/// An in-flight receive with independent progress and cancellation handles.
pub struct ReceiveAttempt {
    worker: tokio::task::JoinHandle<Result<ReadyWorkspace>>,
    metrics: Metrics,
    cancellation: Arc<AtomicBool>,
}
impl ReceiveAttempt {
    /// Obtain a shared view of this receive's progress.
    pub fn metrics(&self) -> Metrics {
        self.metrics.clone()
    }
    /// Obtain the flag used to withdraw authority during the receive.
    pub fn cancellation_flag(&self) -> Arc<AtomicBool> {
        self.cancellation.clone()
    }
    /// Await verification and take ownership of the ready workspace.
    pub async fn finish(self) -> Result<ReadyWorkspace> {
        self.worker.await?
    }
}

/// The authenticated transport a prepared receive starts on.
///
/// This is the only place Aster transport objects reach Portal. Starting is
/// synchronous: the SDK lends the transport (`with_connection`,
/// `with_caller_channel`) only for the submission, and native code retains
/// the exact connection before `Receiver::receive_connection` or
/// `Receiver::receive` returns. A reverse receive therefore starts while the
/// incoming call that lent its transport is still being handled.
pub enum ReceiveTransport<'a> {
    /// A forward pull over the exact connection the host dialed to the source.
    /// The receive worker keeps the connection owner until the receive ends.
    Forward(sdk::rpc::RpcConnection),
    /// A reverse receive over the exact transport of a live incoming call,
    /// borrowed only while starting.
    Reverse(&'a sdk::rpc::CallContext),
}
impl ReceiveTransport<'_> {
    fn start(
        self,
        receiver: &transfer::Receiver,
        options: Value,
    ) -> Result<(
        transfer::Operation<transfer::Ready>,
        Option<sdk::rpc::RpcConnection>,
    )> {
        Ok(match self {
            Self::Forward(connection) => (
                with_connection(&connection, |target| {
                    receiver.receive_connection(target, options)
                })?,
                Some(connection),
            ),
            Self::Reverse(call) => (
                with_caller_channel(call, |target| receiver.receive(target, options))?
                    .ok_or(Error::State("the incoming call has no RPC connection"))??,
                None,
            ),
        })
    }
}

/// A receive whose destination and native options are ready, before Portal has
/// started. All asynchronous and blocking preparation is complete.
pub struct PreparedReceive {
    input: PublishedInput,
    journal: ExecutionJournal,
    native_receiver: transfer::Receiver,
    expected_destination: PathBuf,
    receiver: String,
    live: bool,
    options: Value,
    metrics: Metrics,
    cancellation: Arc<AtomicBool>,
    progress: Box<dyn Fn(Value) + Send + Sync>,
}
impl PreparedReceive {
    /// Obtain the flag used to withdraw authority before or during the receive.
    pub fn cancellation_flag(&self) -> Arc<AtomicBool> {
        self.cancellation.clone()
    }
    /// Start Portal on the given transport and hand the started operation to a
    /// worker. A withdrawal recorded before this call refuses without starting
    /// Portal; failures to start return here rather than from the worker.
    pub fn start(self, transport: ReceiveTransport<'_>) -> Result<ReceiveAttempt> {
        if self.cancellation.load(Ordering::Acquire) {
            return Err(Error::Withdrawn);
        }
        let (operation, retained) = transport.start(&self.native_receiver, self.options)?;
        let metrics = self.metrics.clone();
        let cancellation = self.cancellation.clone();
        let worker = tokio::spawn(run(
            operation,
            retained,
            Started {
                input: self.input,
                journal: self.journal,
                expected_destination: self.expected_destination,
                receiver: self.receiver,
                live: self.live,
                metrics: self.metrics,
                withdrawn: self.cancellation,
                progress: self.progress,
            },
        ));
        Ok(ReceiveAttempt {
            worker,
            metrics,
            cancellation,
        })
    }
}

/// Resolve the destination and build the native receive options. Nothing is
/// started; call [`PreparedReceive::start`] where the transport is available.
pub async fn prepare(
    input: PublishedInput,
    paths: ReceivePaths,
    source: String,
    receiver: String,
    durability: ReceiveDurability,
    progress: impl Fn(Value) + Send + Sync + 'static,
) -> Result<PreparedReceive> {
    let destination = paths.destination.clone();
    let expected_destination =
        tokio::task::spawn_blocking(move || destination.canonicalize()).await??;
    let mut reference = input.reference().clone();
    if reference["kind"] == "finite" && reference.get("receiver").is_none() {
        reference["receiver"] = json!(receiver);
    }
    let durable = durability == ReceiveDurability::Durable;
    let live = reference["kind"] == "live";
    let options = json!({"reference":reference,"expected_source":source,"expected_receiver":receiver,
        "operation":input.id().to_string(),"durable":durable,"strict":false,"audit":live && durable,
        "inventory":paths.inventory,"idle_ms":60000,"options":{"delta":"auto","readers":16,"staged_files":1024}});
    Ok(PreparedReceive {
        input,
        journal: paths.journal,
        native_receiver: paths.receiver,
        expected_destination,
        receiver,
        live,
        options,
        metrics: Metrics::default(),
        cancellation: Arc::new(AtomicBool::new(false)),
        progress: Box::new(progress),
    })
}

/// Worker state carried from a prepared receive into its started operation.
struct Started {
    input: PublishedInput,
    journal: ExecutionJournal,
    expected_destination: PathBuf,
    receiver: String,
    live: bool,
    metrics: Metrics,
    withdrawn: Arc<AtomicBool>,
    progress: Box<dyn Fn(Value) + Send + Sync>,
}
async fn run(
    operation: transfer::Operation<transfer::Ready>,
    transport: Option<sdk::rpc::RpcConnection>,
    started: Started,
) -> Result<ReadyWorkspace> {
    // Keep a dialed connection owner alive until this worker finishes.
    let _transport = transport;
    let Started {
        input,
        journal,
        expected_destination,
        receiver,
        live,
        metrics: observed,
        withdrawn,
        progress,
    } = started;
    let native_cancel = operation.cancellation();
    let retained_cancel = native_cancel.clone();
    let gate_cancel = withdrawn.clone();
    let progress_metrics = observed.clone();
    let mut wait = tokio::task::spawn_blocking(move || -> Result<_> {
        operation
            .wait_with(|notice| {
                if gate_cancel.load(Ordering::Acquire) {
                    return Ok(match notice {
                        transfer::Notice::Progress(_) => transfer::Reply::Continue,
                        _ => transfer::Reply::Reject("workspace authority withdrawn".into()),
                    });
                }
                Ok(match notice {
                    transfer::Notice::Progress(event) => {
                        let event = event.get("progress").unwrap_or(event);
                        if let (Some(phase), Some(done), Some(total)) = (
                            event["phase"].as_str(),
                            event["bytes_done"].as_u64(),
                            event["bytes_total"].as_u64(),
                        ) {
                            *progress_metrics
                                .0
                                .progress
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some((phase.to_owned(), done, total));
                        }
                        progress(event.clone());
                        transfer::Reply::Continue
                    }
                    transfer::Notice::Capacity { path, .. } => {
                        match HostCapacity.available(std::path::Path::new(path)) {
                            Ok(space) => transfer::Reply::Capacity {
                                volume_id: space.volume_id,
                                available_bytes: space.available_bytes,
                            },
                            Err(error) => transfer::Reply::Reject(error.to_string()),
                        }
                    }
                    transfer::Notice::Bind { .. } => transfer::Reply::Reject(
                        "receive unexpectedly requested source binding".into(),
                    ),
                })
            })
            .map_err(Into::into)
    });
    let native = loop {
        tokio::select! {
            result = &mut wait => {
                if withdrawn.load(Ordering::Acquire) {
                    return Err(Error::Withdrawn);
                }
                break result??;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => if withdrawn.load(Ordering::Acquire) {
                // Even a failed cancellation must drain the blocking owner;
                // otherwise finish could return while native writes continue.
                let _cancelled = native_cancel.cancel();
                let _completed = wait.await;
                return Err(Error::Withdrawn);
            },
        }
    };
    let receipt_value = native.receipt()?;
    let digest_field = if live {
        "request_digest"
    } else {
        "manifest_digest"
    };
    if receipt_value.get(digest_field).is_none() {
        return Err(Error::MissingInputDigest);
    }
    let receipt: crate::CompletionReceipt = serde_json::from_value(receipt_value.clone())?;
    if live {
        let expected: [u8; 32] =
            serde_json::from_value(input.reference()["request_digest"].clone())?;
        if receipt.request_digest != expected {
            return Err(Error::DigestMismatch);
        }
    }
    if receipt.transfer_id != input.id().to_string()
        || receipt.receiver_node_id != receiver
        || std::path::Path::new(&receipt.destination) != expected_destination
    {
        return Err(Error::ReceiptMismatch);
    }
    let stats = native.details()["stats"].clone();
    observed.0.payload.store(
        stats["payload_bytes"].as_u64().unwrap_or(0),
        Ordering::Release,
    );
    observed.0.reused.store(
        stats["reused_bytes"].as_u64().unwrap_or(0),
        Ordering::Release,
    );
    Ok(ReadyWorkspace {
        native,
        receipt,
        stats,
        cancellation: retained_cancel,
        withdrawn,
        journal,
    })
}
