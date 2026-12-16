//! Completion subscriptions carry no cancellation authority over a transfer.
use serde_json::Value;
use std::{collections::BTreeMap, time::Duration};
use tokio::sync::{Mutex, watch};

pub(super) const MAX_WAIT: Duration = Duration::from_secs(20);

pub(super) struct ActiveTransfer {
    pub status: Value,
    terminal: watch::Sender<Option<Value>>,
}
impl ActiveTransfer {
    pub(crate) fn new(status: Value) -> Self {
        let (terminal, _) = watch::channel(None);
        Self { status, terminal }
    }
    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<Value>> {
        self.terminal.subscribe()
    }
    /// Called after outcome persistence, while holding the active-map lock.
    pub(crate) fn persistence_failed(&mut self, mut status: Value, failure: &str) {
        status["state"] = serde_json::json!("failed");
        status["error"] = serde_json::json!(format!("cannot retain transfer outcome: {failure}"));
        self.complete(status);
    }
    pub(crate) fn complete(&mut self, status: Value) {
        self.status = status.clone();
        let _ = self.terminal.send_replace(Some(status));
    }
}

pub(super) async fn finish_transfer(
    active: &Mutex<BTreeMap<String, ActiveTransfer>>,
    id: &str,
    status: Value,
    retained: anyhow::Result<()>,
) {
    let mut active = active.lock().await;
    if let Err(failure) = &retained {
        tracing::error!(target: "ax::workspace", transfer_id=id, %failure, "cannot retain transfer outcome");
    }
    if let Some(mut transfer) = active.remove(id) {
        match retained {
            Ok(()) => transfer.complete(status),
            Err(failure) => transfer.persistence_failed(status, &failure.to_string()),
        }
    }
}

#[derive(Debug)]
pub(super) enum WaitOutcome {
    Terminal(Value),
    TimedOut,
    Closed,
}

pub(super) async fn wait_terminal(
    mut updates: watch::Receiver<Option<Value>>,
    limit: Duration,
) -> WaitOutcome {
    match tokio::time::timeout(limit, async {
        loop {
            if let Some(status) = updates.borrow_and_update().clone() {
                return WaitOutcome::Terminal(status);
            }
            if updates.changed().await.is_err() {
                return WaitOutcome::Closed;
            }
        }
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => WaitOutcome::TimedOut,
    }
}
