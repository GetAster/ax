//! Typed access to the messaging v1 store.
//!
//! [`V1Store`] wraps the existing serialized connection owner. Record writes
//! and their events go through one `Transaction` so a state change and its
//! wake hint cannot be separated by a crash. Readers validate every record;
//! no code trusts a retained value only because the store returned it.
//!
//! The store lives at [`store_path`], a distinct location under the host's
//! private state directory. It is initialized with the format marker
//! `crate::messaging::v1::FORMAT_MARKER` and never reads experimental
//! messaging data.

use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::db::{MAX_EVENT_PRUNE_BATCH, Store, V1Write};

use super::events::{Event, EventDraft, EventRetention, PrincipalScope, PruneOutcome};
use super::local::{OutgoingState, OutgoingStateKind};
use super::message::Destination;
use super::records::{Attempt, MailboxKey, MailboxRun, Processing, Record, SessionReference};
use crate::messaging::keys::PublicKey;

/// Directory created under the private state directory for the v1 store.
pub(crate) const STORE_DIRECTORY: &str = "messaging-v1";

/// Most rows one maintenance pass deletes from each record class. It bounds
/// how long the store's single writer is held; the next pass continues any
/// remaining backlog.
pub(crate) const MAX_PRUNE_BATCH_PER_CLASS: usize = 1024;

/// Resolve the v1 store database inside the host's private state directory.
/// The path is deliberately unrelated to the experimental inbox database.
pub fn store_path(state_directory: &Path) -> PathBuf {
    state_directory.join(STORE_DIRECTORY).join("db")
}

/// The inbox connection owner exited before acknowledging an operation.
#[derive(Debug, Clone, Copy)]
pub struct StoreOwnerStopped {
    pub(super) during_startup: bool,
}

impl std::fmt::Display for StoreOwnerStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.during_startup {
            return f.write_str("inbox owner stopped during startup");
        }
        f.write_str("inbox owner stopped")
    }
}

impl std::error::Error for StoreOwnerStopped {}

/// Why one typed record read failed. A store or transport failure may clear on
/// a later attempt; a decode failure is permanent for that row. Callers that
/// settle state on read failure must tell them apart.
#[derive(Debug)]
pub(crate) enum RecordReadError {
    Transient(anyhow::Error),
    Corrupt(anyhow::Error),
}

/// A group of record writes and events committed as one database transaction.
#[derive(Default)]
pub(crate) struct Transaction {
    writes: Vec<V1Write>,
    events: Vec<EventDraft>,
}

impl Transaction {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a record. The record is validated before it reaches
    /// the store.
    pub(crate) fn put<R: Record>(&mut self, record: &R) -> Result<()> {
        self.push(record, false)
    }

    /// Insert a record unless an identical one already exists. A different
    /// retained value fails the transaction instead of being overwritten.
    pub(crate) fn create<R: Record>(&mut self, record: &R) -> Result<()> {
        self.push(record, true)
    }

    /// Delete one retained record in the same transaction as its replacements.
    /// The store restricts deletion to a present directory entry and to the
    /// transient incomplete-exchange marker; a terminal removal tombstone is
    /// never dropped.
    pub(crate) fn delete<R: Record>(&mut self, id: &str) -> Result<()> {
        ensure!(!id.is_empty(), "{} record id is empty", R::KIND);
        ensure!(
            !self.writes.iter().any(|write| write.matches(R::KIND, id)),
            "duplicate {} record in one transaction",
            R::KIND
        );
        self.writes.push(V1Write::Delete {
            kind: R::KIND,
            id: id.to_owned(),
        });
        Ok(())
    }

    /// Append an event to the same transaction. The store assigns its
    /// sequence after all writes succeed.
    pub(crate) fn event(&mut self, draft: EventDraft) -> Result<()> {
        draft.validate()?;
        ensure!(
            !self
                .events
                .iter()
                .any(|event| event.event_id == draft.event_id),
            "duplicate event ID in one transaction"
        );
        self.events.push(draft);
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.writes.is_empty() && self.events.is_empty()
    }

    fn push<R: Record>(&mut self, record: &R, create_only: bool) -> Result<()> {
        record.validate()?;
        ensure!(
            record.schema_version() == R::SCHEMA_VERSION,
            "unsupported {} schema version {}; expected {}",
            R::KIND,
            record.schema_version(),
            R::SCHEMA_VERSION
        );
        let id = record.storage_id();
        ensure!(!id.is_empty(), "{} record id is empty", R::KIND);
        ensure!(
            !self.writes.iter().any(|write| write.matches(R::KIND, &id)),
            "duplicate {} record in one transaction",
            R::KIND
        );
        self.writes.push(V1Write::Put {
            id,
            record: record.clone().into(),
            create_only,
        });
        Ok(())
    }
}

/// Events committed by one transaction, with their assigned sequences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Committed {
    pub events: Vec<Event>,
}

/// Retained records deleted by one maintenance pass, by class. The counts are
/// reported so a pass is visible in logs and tests; they are not state. Serde
/// is the store channel's encoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordPruneOutcome {
    pub conversation_entries: u64,
    pub processing: u64,
    pub outgoing_states: u64,
    pub dispositions: u64,
    pub terminal_dispositions: u64,
    pub operation_results: u64,
    pub pending_cancellations: u64,
    pub attempts: u64,
    pub processing_stops: u64,
    pub fetch_attributions: u64,
}

impl RecordPruneOutcome {
    pub(crate) fn total(self) -> u64 {
        self.conversation_entries
            + self.processing
            + self.outgoing_states
            + self.dispositions
            + self.terminal_dispositions
            + self.operation_results
            + self.pending_cancellations
            + self.attempts
            + self.processing_stops
            + self.fetch_attributions
    }
}

/// Records that must be reconciled before a restart can claim new work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveWork {
    pub processing: Vec<Processing>,
    pub runs: Vec<MailboxRun>,
    pub attempts: Vec<Attempt>,
}

/// Durable messaging v1 store.
#[derive(Clone)]
pub struct V1Store {
    store: Store,
}

/// Which due rows [`V1Store::due_processing_for`] should return.
///
/// The scheduler's claim and mailbox-due paths want every due row; the hook's
/// bounded pending page wants unnotified rows only, so already noticed mail
/// cannot hide newer work; the live-session notice loop wants rows the
/// currently attached session has not been told about, so a replacement
/// session is told again about mail its predecessor received a notice for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DuePageFilter {
    All,
    Unnotified,
    UnnotifiedFor(SessionReference),
}

impl V1Store {
    /// Open or initialize the store at an explicit path. Use [`store_path`]
    /// for the production location.
    pub async fn open(path: PathBuf) -> Result<Self> {
        Ok(Self {
            store: Store::open(path).await?,
        })
    }

    /// Stop the connection owner and release the exclusive lock.
    pub async fn close(&self) -> std::result::Result<(), StoreOwnerStopped> {
        self.store.close().await
    }

    /// Exercise the owner's panic path through an actual queued operation.
    #[cfg(all(unix, feature = "test-support"))]
    pub async fn panic_owner_on_next_read(&self, path: &Path) -> Result<()> {
        super::db::panic_next_apply(path);
        self.list::<super::records::MailboxPolicy>().await?;
        Ok(())
    }

    /// Complete when the serialized connection owner has exited, however it
    /// exited. The broker's recover arm awaits this so a dead store restarts
    /// the broker instead of failing every later call.
    pub async fn owner_stopped(&self) {
        self.store.owner_stopped().await;
    }

    pub(crate) async fn get<R: Record>(&self, id: &str) -> Result<Option<R>> {
        self.store
            .read_record(id.to_owned())
            .await
            .map_err(|error| match error {
                RecordReadError::Transient(error) | RecordReadError::Corrupt(error) => error,
            })
    }

    pub(crate) async fn list<R: Record>(&self) -> Result<Vec<R>> {
        self.store.list_records::<R>().await?.into_iter().collect()
    }

    /// Read one record while distinguishing a transient store failure from a
    /// permanently undecodable row. Retryable callers must not settle state on
    /// a transient failure, and must not retry a corrupt row forever.
    pub(crate) async fn get_checked<R: Record>(
        &self,
        id: &str,
    ) -> std::result::Result<Option<R>, RecordReadError> {
        self.store.read_record(id.to_owned()).await
    }

    /// List records keeping each row's decode error separate. A caller that
    /// treats rows as independent work can skip one unreadable record without
    /// hiding every other retained record from the same scan.
    pub(crate) async fn list_tolerant<R: Record>(&self) -> Result<Vec<Result<R>>> {
        self.store.list_records::<R>().await
    }

    /// Outgoing-state rows in one of `states`, decoded with the same per-row
    /// tolerance as [`Self::list_tolerant`]. `unobserved_only` additionally excludes
    /// forwarded rows that already carry an observation. The query is served
    /// by the `records_outgoing_state` index, so terminal history does not
    /// grow the sender's per-tick work set.
    pub(crate) async fn outgoing_in_states(
        &self,
        states: &[OutgoingStateKind],
        unobserved_only: bool,
    ) -> Result<Vec<Result<OutgoingState>>> {
        self.store
            .outgoing_in_states(states.to_vec(), unobserved_only)
            .await
    }

    /// Commit record writes and events atomically. Wake workers only after
    /// this returns.
    pub(crate) async fn commit(&self, transaction: Transaction) -> Result<Committed> {
        if transaction.is_empty() {
            return Ok(Committed { events: Vec::new() });
        }
        let events = self
            .store
            .transaction(transaction.writes, transaction.events)
            .await?;
        Ok(Committed { events })
    }

    /// Read at most `limit` events after `cursor`, optionally exact-matching
    /// one principal scope. The service must pass the authenticated scope;
    /// the store does not expand it to related principals.
    pub(crate) async fn events_after(
        &self,
        cursor: u64,
        limit: usize,
        principal: Option<PrincipalScope>,
    ) -> Result<Vec<Event>> {
        self.store.events_after(cursor, limit, principal).await
    }

    /// Retained `DirectoryChanged` events for one owning node above
    /// `cursor`, ordered by directory change sequence. Serving a page uses
    /// the durable event as the sequencing record; the signed descriptor
    /// bytes are read from the matching change record.
    pub(crate) async fn directory_changes_after(
        &self,
        node: PublicKey,
        cursor: u64,
        limit: usize,
    ) -> Result<Vec<Event>> {
        self.store
            .directory_changes_after(node, cursor, limit)
            .await
    }

    /// The persisted replay boundary and last assigned sequence.
    pub(crate) async fn event_retention(&self) -> Result<EventRetention> {
        self.store.event_retention().await
    }

    /// Prune a contiguous prefix of events older than the 30-day retention
    /// horizon. `minimum_retained_sequence` is an explicit floor: events at or
    /// above it are never pruned. `None` applies no floor. At most
    /// `MAX_EVENT_PRUNE_BATCH` events are removed per call, so a large backlog
    /// drains across the daemon's maintenance passes. The daemon's maintenance
    /// pass schedules this every
    /// `MAINTENANCE_INTERVAL_MS`; a
    /// consumer that still needs a range passes its own floor explicitly.
    pub async fn prune_events(
        &self,
        now_ms: u64,
        minimum_retained_sequence: Option<u64>,
    ) -> Result<PruneOutcome> {
        self.prune_events_limited(now_ms, minimum_retained_sequence, MAX_EVENT_PRUNE_BATCH)
            .await
    }

    /// Event prune with an explicit per-pass batch. Tests use a small batch to
    /// prove the prefix drains across passes; production uses the bounded
    /// default.
    pub(crate) async fn prune_events_limited(
        &self,
        now_ms: u64,
        minimum_retained_sequence: Option<u64>,
        limit: usize,
    ) -> Result<PruneOutcome> {
        self.store
            .prune_events(now_ms, minimum_retained_sequence, limit)
            .await
    }

    /// Prune terminal records older than the 30-day retention horizon. Each
    /// class is bounded by `limit` rows per call so one pass cannot hold the
    /// store's single writer for a long time; the next pass continues. Live
    /// work (unfinished forwarding, active processing, un-fetched mail) is
    /// never deleted.
    pub(crate) async fn prune_records(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<RecordPruneOutcome> {
        self.store.prune_records(now_ms, limit).await
    }

    /// Number of incoming envelopes a mailbox still holds. One `processing`
    /// record is committed atomically with every accepted incoming envelope,
    /// so this count is the mailbox's retained-envelope count and it uses the
    /// existing recipient index.
    pub(crate) async fn retained_envelopes(&self, destination: Destination) -> Result<u64> {
        self.store.retained_envelopes(destination).await
    }

    /// Read recoverable work after a restart: unfinished processing,
    /// mailbox runs holding a generation, and attempts that are not known
    /// terminal. The scheduler reconciles these before claiming new launches.
    pub(crate) async fn active_work(&self) -> Result<ActiveWork> {
        let processing = self
            .list::<Processing>()
            .await?
            .into_iter()
            .filter(|record| record.state.is_active())
            .collect();
        let runs = self
            .list::<MailboxRun>()
            .await?
            .into_iter()
            .filter(|record| record.current_attempt.is_some())
            .collect();
        let attempts = self
            .list::<Attempt>()
            .await?
            .into_iter()
            .filter(|record| record.outcome.state.is_active())
            .collect();
        Ok(ActiveWork {
            processing,
            runs,
            attempts,
        })
    }

    /// Processing records due at or before `now_ms` for one mailbox, oldest
    /// due first, selected by `filter`. Finished and held records never
    /// appear, so retained history does not grow the scheduler's work set,
    /// and another mailbox's backlog cannot consume this mailbox's page.
    pub(crate) async fn due_processing_for(
        &self,
        mailbox: MailboxKey,
        now_ms: u64,
        limit: usize,
        filter: DuePageFilter,
    ) -> Result<Vec<Processing>> {
        let (unnotified_only, notified_session) = match filter {
            DuePageFilter::All => (false, None),
            DuePageFilter::Unnotified => (true, None),
            DuePageFilter::UnnotifiedFor(reference) => (true, Some(reference.storage_key())),
        };
        self.store
            .due_processing_for(mailbox, now_ms, limit, unnotified_only, notified_session)
            .await
    }

    /// Processing rows currently held for one mailbox, oldest first. Held
    /// rows never enter the due-work query; a cause-clear signal reads them
    /// here to return them to pending work for re-evaluation.
    pub(crate) async fn held_processing_for(
        &self,
        mailbox: MailboxKey,
        limit: usize,
    ) -> Result<Vec<Processing>> {
        self.store.held_processing_for(mailbox, limit).await
    }

    /// Mailbox runs that currently own a generation and must be reconciled
    /// before the mailbox may claim another.
    pub(crate) async fn active_runs(&self) -> Result<Vec<MailboxRun>> {
        self.store.active_runs().await
    }

    /// Reuse this store's single serialized connection for the execution
    /// driver's small `execution_attempt` records. Both record families then
    /// share one durability boundary and one file lock.
    pub(crate) fn execution_store(
        &self,
    ) -> std::sync::Arc<dyn crate::messaging::execution::ExecutionStore> {
        crate::messaging::execution::records_for(self.store.clone())
    }
}

pub(super) fn decode_record<R: Record>(value: Value) -> Result<R> {
    let version = value
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("{} record has no schema version", R::KIND))?;
    ensure!(
        version == u64::from(R::SCHEMA_VERSION),
        "unsupported {} record version {version}; expected {}",
        R::KIND,
        R::SCHEMA_VERSION
    );
    let record: R = serde_json::from_value(value)?;
    record.validate()?;
    Ok(record)
}
