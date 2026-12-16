//! Retention work for messages, events and the directory.

use super::*;

impl V1MessagingHost {
    /// One retention pass: prune detailed events and terminal records older
    /// than [`EVENT_RETENTION_MS`](super::super::events::EVENT_RETENTION_MS). Records
    /// that still hold live work are never deleted: un-fetched mail, active
    /// processing, and unfinished forwarding or cancellation rows stay until
    /// they settle. Each record class is bounded per class by
    /// [`MAX_PRUNE_BATCH_PER_CLASS`] so a large backlog is drained across
    /// passes instead of holding the store writer for one long transaction.
    ///
    /// The event pass applies no floor: a local watch cursor that falls behind
    /// the retention boundary reports a gap and resumes at the boundary.
    ///
    /// The pass holds the host operation lock so a multi-read host operation
    /// (accept, reply, forward) cannot observe records disappearing midway. The
    /// per-class batch bounds the time that lock is held.
    pub(crate) async fn maintain(&self, now_ms: u64) -> Result<MaintenanceOutcome> {
        let _guard = self.0.operation.lock().await;
        let events = self.0.store.prune_events(now_ms, None).await?;
        let records = self
            .0
            .store
            .prune_records(now_ms, MAX_PRUNE_BATCH_PER_CLASS)
            .await?;
        Ok(MaintenanceOutcome { events, records })
    }

    // ------------------------------------------------------------------
    // Sender forwarding interface. The forwarder owns no durable state;
    // these methods are its only transition path.
    // ------------------------------------------------------------------
}
