//! Serialized v1 database owner.
//!
//! One thread owns the single Turso connection, the private file lock and the
//! durability pragmas. Every v1 operation runs on that thread, so record reads,
//! atomic record-plus-event transactions and the execution-record accessor
//! share one serialization point. The format marker is written only by
//! [`initialize_v1`] and validated on every open; there is no marker-free mode
//! and no experimental inbox operation.

use anyhow::{Result, anyhow, ensure};
use fs2::FileExt;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
};
use tokio::sync::{mpsc, oneshot, watch};

use super::store::StoreOwnerStopped;
use crate::messaging::execution::{AttemptRecord, RECORD_KIND};
use crate::messaging::keys::PublicKey;
use crate::messaging::v1::events::{
    EVENT_RETENTION_MS, Event, EventDraft, EventRetention, PrincipalScope, PruneOutcome,
};
use crate::messaging::v1::local::{OutgoingState, OutgoingStateKind};
use crate::messaging::v1::message::Destination;
use crate::messaging::v1::records::{
    Attempt, ConversationEntry, DirectoryEntry, DirectoryIncomplete, DirectorySequence,
    Disposition, DispositionKind, FetchAttribution, MailboxKey, MailboxPolicy, MailboxRun,
    OperationResult, PendingCancellation, Processing, ProcessingStop, RECORD_SCHEMA_VERSION,
    Record, StoredRecord, TerminalDisposition,
};
use crate::messaging::v1::store::{
    MAX_PRUNE_BATCH_PER_CLASS, RecordPruneOutcome, RecordReadError, decode_record,
};

const MARKER_KIND: &str = "store_marker";
const MARKER_ID: &str = "format";
const EVENTS_TABLE: &str = "v1_events";
const META_TABLE: &str = "v1_meta";
const EVENT_SEQUENCE_KEY: &str = "event_sequence";
const RETAINED_CURSOR_KEY: &str = "events_retained_from";

/// Most events one retention pass deletes. The prefix is contiguous, so a
/// larger backlog drains across passes instead of holding the store writer for
/// one long transaction.
pub(crate) const MAX_EVENT_PRUNE_BATCH: usize = 16_384;

/// One record change in a v1 transaction.
pub(super) enum V1Write {
    Put {
        id: String,
        record: StoredRecord,
        create_only: bool,
    },
    Delete {
        kind: &'static str,
        id: String,
    },
}

impl V1Write {
    pub(super) fn matches(&self, kind: &str, id: &str) -> bool {
        match self {
            Self::Put {
                id: key, record, ..
            } => record.kind() == kind && key == id,
            Self::Delete {
                kind: record_kind,
                id: key,
            } => *record_kind == kind && key == id,
        }
    }

    fn encode(self) -> Result<SqlWrite> {
        Ok(match self {
            Self::Put {
                id,
                record,
                create_only,
            } => SqlWrite {
                kind: record.kind(),
                id,
                value: record.to_value()?,
                create_only,
                record: Some(record),
            },
            Self::Delete { kind, id } => SqlWrite {
                kind,
                id,
                value: Value::Null,
                create_only: false,
                record: None,
            },
        })
    }
}

// SQL comparisons preserve the serialized record, including the distinction
// between omitted and explicit fields used by create-only replay.
struct SqlWrite {
    kind: &'static str,
    id: String,
    value: Value,
    create_only: bool,
    record: Option<StoredRecord>,
}

type DatabaseFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + 'a>>;
type DatabaseTask =
    Box<dyn for<'a> FnOnce(&'a Database) -> Pin<Box<dyn Future<Output = ()> + 'a>> + Send>;

enum Request {
    Run(DatabaseTask),
    Close(oneshot::Sender<()>),
}

/// Most requests the owner thread may hold queued. Every v1 operation funnels
/// through one channel, so a stalled disk fills the queue and the senders then
/// wait instead of growing memory without limit.
const STORE_QUEUE_CAPACITY: usize = 256;

#[derive(Clone)]
pub(crate) struct Store {
    sender: mpsc::Sender<Request>,
    /// The sender is held only by the owner thread; its drop (owner exit,
    /// panic or close) completes [`Store::owner_stopped`]. No value is ever
    /// sent, so `changed()` on this receiver completes only on that drop.
    owner_alive: watch::Receiver<bool>,
}

impl Store {
    /// Open or initialize the v1 store at `path`.
    pub(crate) async fn open(path: PathBuf) -> Result<Self> {
        let (sender, mut receiver) = mpsc::channel::<Request>(STORE_QUEUE_CAPACITY);
        let (owner_alive, owner_stopped) = watch::channel(false);
        let (ready, started) = oneshot::channel();
        std::thread::Builder::new()
            .name("ax-inbox".into())
            .spawn(move || {
                let _owner_alive = owner_alive;
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        let _ = ready.send(Err(e.into()));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let db = match Database::open(&path).await {
                        Ok(db) => {
                            let _ = ready.send(Ok(()));
                            db
                        }
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    while let Some(request) = receiver.recv().await {
                        let task = match request {
                            Request::Run(task) => task,
                            Request::Close(reply) => {
                                drop(db);
                                let _ = reply.send(());
                                break;
                            }
                        };
                        #[cfg(all(unix, feature = "test-support"))]
                        if take_injected_apply_panic(&path) {
                            panic!("test-injected store apply panic");
                        }
                        task(&db).await;
                    }
                });
            })?;
        started.await.map_err(|_| StoreOwnerStopped {
            during_startup: true,
        })??;
        Ok(Self {
            sender,
            owner_alive: owner_stopped,
        })
    }

    // The queue erases the operation, not its result. Each request owns a
    // reply channel with the operation's return type. Database futures run only
    // on the owner thread and do not need to be Send.
    async fn execute<T: Send + 'static>(
        &self,
        operation: impl for<'a> FnOnce(&'a Database) -> DatabaseFuture<'a, T> + Send + 'static,
    ) -> Result<T> {
        let (reply, result) = oneshot::channel();
        self.sender
            .send(Request::Run(Box::new(move |db| {
                Box::pin(async move {
                    let _ = reply.send(operation(db).await);
                })
            })))
            .await
            .map_err(|_| StoreOwnerStopped {
                during_startup: false,
            })?;
        result.await.map_err(|_| StoreOwnerStopped {
            during_startup: false,
        })?
    }

    pub(crate) async fn close(&self) -> std::result::Result<(), StoreOwnerStopped> {
        let (reply, result) = oneshot::channel();
        self.sender
            .send(Request::Close(reply))
            .await
            .map_err(|_| StoreOwnerStopped {
                during_startup: false,
            })?;
        result.await.map_err(|_| StoreOwnerStopped {
            during_startup: false,
        })
    }

    pub(super) async fn read_record<R: Record>(
        &self,
        id: String,
    ) -> std::result::Result<Option<R>, RecordReadError> {
        self.execute(move |db| {
            Box::pin(async move {
                let value = db.get::<Value>(R::KIND, &id).await?;
                Ok(value
                    .filter(|value| !value.is_null())
                    .map(decode_record::<R>)
                    .transpose()
                    .map_err(RecordReadError::Corrupt))
            })
        })
        .await
        .map_err(RecordReadError::Transient)?
    }

    pub(super) async fn list_records<R: Record>(&self) -> Result<Vec<Result<R>>> {
        self.execute(|db| {
            Box::pin(async move {
                Ok(db
                    .list::<Value>(R::KIND)
                    .await?
                    .into_iter()
                    .map(decode_record::<R>)
                    .collect())
            })
        })
        .await
    }

    pub(super) async fn outgoing_in_states(
        &self,
        states: Vec<OutgoingStateKind>,
        unobserved_only: bool,
    ) -> Result<Vec<Result<OutgoingState>>> {
        self.execute(move |db| {
            Box::pin(async move {
                let states = states
                    .iter()
                    .map(|state| {
                        serde_json::to_value(state)?
                            .as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow!("outgoing state has no wire name"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(db
                    .outgoing_in_states(&states, unobserved_only)
                    .await?
                    .into_iter()
                    .map(decode_record::<OutgoingState>)
                    .collect())
            })
        })
        .await
    }

    pub(super) async fn transaction(
        &self,
        writes: Vec<V1Write>,
        drafts: Vec<EventDraft>,
    ) -> Result<Vec<Event>> {
        self.execute(move |db| {
            Box::pin(async move {
                let writes = writes
                    .into_iter()
                    .map(V1Write::encode)
                    .collect::<Result<Vec<_>>>()?;
                let sequences = db.v1_transaction(&writes, &drafts).await?;
                ensure!(
                    sequences.len() == drafts.len(),
                    "store committed a different number of events than requested"
                );
                drafts
                    .into_iter()
                    .zip(sequences)
                    .map(|(draft, sequence)| Event::from_draft(draft, sequence))
                    .collect()
            })
        })
        .await
    }

    pub(super) async fn events_after(
        &self,
        cursor: u64,
        limit: usize,
        principal: Option<PrincipalScope>,
    ) -> Result<Vec<Event>> {
        self.execute(move |db| {
            Box::pin(async move { db.events_after(cursor, limit, principal.as_ref()).await })
        })
        .await
    }

    pub(super) async fn directory_changes_after(
        &self,
        node: PublicKey,
        cursor: u64,
        limit: usize,
    ) -> Result<Vec<Event>> {
        self.execute(move |db| {
            Box::pin(async move { db.directory_changes_after(&node, cursor, limit).await })
        })
        .await
    }

    pub(super) async fn event_retention(&self) -> Result<EventRetention> {
        self.execute(|db| Box::pin(db.retention())).await
    }

    pub(super) async fn prune_events(
        &self,
        now_ms: u64,
        minimum: Option<u64>,
        limit: usize,
    ) -> Result<PruneOutcome> {
        self.execute(move |db| Box::pin(db.prune(now_ms, minimum, limit)))
            .await
    }

    pub(super) async fn prune_records(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<RecordPruneOutcome> {
        self.execute(move |db| Box::pin(db.prune_records(now_ms, limit)))
            .await
    }

    pub(super) async fn retained_envelopes(&self, destination: Destination) -> Result<u64> {
        self.execute(move |db| Box::pin(async move { db.retained_envelopes(&destination).await }))
            .await
    }

    pub(super) async fn due_processing_for(
        &self,
        mailbox: MailboxKey,
        now_ms: u64,
        limit: usize,
        unnotified_only: bool,
        notified_session: Option<String>,
    ) -> Result<Vec<Processing>> {
        self.execute(move |db| {
            Box::pin(async move {
                db.due_processing_for_mailbox(
                    now_ms,
                    &mailbox.node,
                    &mailbox.agent,
                    limit,
                    unnotified_only,
                    notified_session.as_deref(),
                )
                .await?
                .into_iter()
                .map(decode_record::<Processing>)
                .collect()
            })
        })
        .await
    }

    pub(super) async fn held_processing_for(
        &self,
        mailbox: MailboxKey,
        limit: usize,
    ) -> Result<Vec<Processing>> {
        self.execute(move |db| {
            Box::pin(async move {
                db.held_processing_for_mailbox(&mailbox.node, &mailbox.agent, limit)
                    .await?
                    .into_iter()
                    .map(decode_record::<Processing>)
                    .collect()
            })
        })
        .await
    }

    pub(super) async fn active_runs(&self) -> Result<Vec<MailboxRun>> {
        self.execute(|db| {
            Box::pin(async move {
                db.active_runs()
                    .await?
                    .into_iter()
                    .map(decode_record::<MailboxRun>)
                    .collect()
            })
        })
        .await
    }

    pub(crate) async fn execution_record(&self, id: String) -> Result<Option<AttemptRecord>> {
        self.execute(move |db| {
            Box::pin(async move {
                db.get::<Value>(RECORD_KIND, &id)
                    .await?
                    .filter(|value| !value.is_null())
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(Into::into)
            })
        })
        .await
    }

    pub(crate) async fn save_execution_record(
        &self,
        record: AttemptRecord,
        create_only: bool,
    ) -> Result<AttemptRecord> {
        self.execute(move |db| {
            Box::pin(async move {
                let id = &record.request.request_id;
                let value = serde_json::to_value(&record)?;
                if create_only && let Some(existing) = db.get::<Value>(RECORD_KIND, id).await? {
                    ensure!(
                        existing == value,
                        "{RECORD_KIND} record {id} conflicts with retained state"
                    );
                    return Ok(serde_json::from_value(existing)?);
                }
                db.put(RECORD_KIND, id, &value).await?;
                Ok(record)
            })
        })
        .await
    }

    /// Complete when the owner thread has exited, however it exited. The
    /// broker's recover arm awaits this so a dead store restarts the broker
    /// instead of failing every later call.
    pub(crate) async fn owner_stopped(&self) {
        // The Err result is the signal: the owner dropped its sender.
        let mut alive = self.owner_alive.clone();
        let _ = alive.changed().await;
    }
}

/// Test-only fault injection: make the next apply on the store at `path`
/// panic inside the owner thread. Keyed by path so parallel tests with their
/// own stores cannot consume each other's injection (a path is held by one
/// store at a time anyway, through the file lock).
#[cfg(all(unix, feature = "test-support"))]
pub(crate) fn panic_next_apply(path: &Path) {
    *crate::platform::unpoisoned(NEXT_APPLY_PANIC.lock()) = Some(path.to_owned());
}

#[cfg(all(unix, feature = "test-support"))]
fn take_injected_apply_panic(path: &Path) -> bool {
    let mut pending = crate::platform::unpoisoned(NEXT_APPLY_PANIC.lock());
    if pending.as_deref() == Some(path) {
        *pending = None;
        true
    } else {
        false
    }
}

#[cfg(all(unix, feature = "test-support"))]
static NEXT_APPLY_PANIC: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

struct Database {
    conn: turso::Connection,
    _db: turso::Database,
    // Declared last so it drops after the connection and database.
    _lock: crate::files::LockedFile,
}

fn private_file(path: &Path) -> Result<std::fs::File> {
    #[cfg(windows)]
    let file =
        crate::platform::windows::open_private_file(path).map_err(|error| anyhow!("{error}"))?;
    #[cfg(not(windows))]
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)?
    };
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "inbox requires regular files");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == crate::platform::euid() && metadata.mode() & 0o077 == 0,
            "inbox files must be private and owned by this user"
        );
    }
    Ok(file)
}

/// One mailbox's held processing page, oldest first: `?1` node, `?2` agent,
/// `?3` limit. It seeks the state index for the same reason as
/// [`due_processing_sql`].
const HELD_PROCESSING_SQL: &str = "SELECT value FROM records INDEXED BY records_outgoing_state \
     WHERE kind='processing' AND json_extract(value,'$.state') = 'held' \
     AND json_extract(value,'$.recipient.kind') = 'mailbox' \
     AND json_extract(value,'$.recipient.node') = ?1 \
     AND json_extract(value,'$.recipient.agent') = ?2 \
     ORDER BY id ASC LIMIT ?3";

/// The processing states the due-work page reads, one state-index seek each.
const DUE_PROCESSING_STATES: [&str; 2] = ["pending", "retry_wait"];

/// One state's due-work page for one mailbox. The `INDEXED BY` clause is
/// required: the store's planner does not choose an expression index on its
/// own and seeks one only on an equality, so without it every call reads and
/// parses every retained processing record. Parameters: `?1` node, `?2` agent,
/// `?3` now, `?4` limit, `?5` state and, for a session-scoped notice page,
/// `?6` the session.
fn due_processing_sql(unnotified_only: bool, session_scoped: bool) -> String {
    let unnotified = match (unnotified_only, session_scoped) {
        (false, _) => "",
        (true, false) => " AND json_extract(value,'$.notified_at_ms') IS NULL",
        (true, true) => {
            " AND (json_extract(value,'$.notified_at_ms') IS NULL \
             OR COALESCE(json_extract(value,'$.notified_session'),'') != ?6)"
        }
    };
    format!(
        "SELECT COALESCE(json_extract(value,'$.next_due_ms'),json_extract(value,'$.first_eligible_ms')) AS due, \
         id, value FROM records INDEXED BY records_outgoing_state \
         WHERE kind='processing' AND json_extract(value,'$.state') = ?5 \
         AND json_extract(value,'$.recipient.kind') = 'mailbox' \
         AND json_extract(value,'$.recipient.node') = ?1 \
         AND json_extract(value,'$.recipient.agent') = ?2{unnotified} \
         AND COALESCE(json_extract(value,'$.next_due_ms'),json_extract(value,'$.first_eligible_ms')) <= ?3 \
         ORDER BY due ASC, id ASC LIMIT ?4"
    )
}

impl Database {
    async fn open(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("inbox path has no parent"))?;
        #[cfg(windows)]
        crate::platform::windows::create_private_directory(parent)
            .map_err(|error| anyhow!("{error}"))?;
        #[cfg(not(windows))]
        {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent)?;
        }
        let metadata = std::fs::symlink_metadata(parent)?;
        ensure!(metadata.is_dir(), "inbox directory cannot be a symlink");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                metadata.uid() == crate::platform::euid() && metadata.mode() & 0o077 == 0,
                "inbox directory must be private and owned by this user"
            );
        }
        #[cfg(windows)]
        crate::platform::windows::verify_private_directory(parent).map_err(|error| {
            anyhow!("inbox directory must be private and owned by this user: {error}")
        })?;
        let lock = private_file(&path.with_extension("lock"))?;
        // Only an already-held lock means contention; any other failure (for
        // example an interrupted flock call) must surface as itself instead of
        // blaming a second host. Windows reports a held lock as a lock
        // violation, not as "would block", so compare with the platform's
        // own contended error as well.
        match lock.try_lock_exclusive() {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
            {
                return Err(anyhow!("inbox already owned by another host"));
            }
            Err(error) => return Err(error.into()),
        }
        drop(private_file(path)?);
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{}{suffix}", path.display()));
            if suffix == "-wal" || std::fs::symlink_metadata(&side).is_ok() {
                drop(private_file(&side)?);
            }
        }
        let db = turso::Builder::new_local(
            path.to_str()
                .ok_or_else(|| anyhow!("inbox path must be UTF-8"))?,
        )
        .build()
        .await?;
        let conn = db.connect()?;
        let mut rows = conn.query("PRAGMA journal_mode=WAL", ()).await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| anyhow!("inbox WAL unavailable"))?;
        ensure!(
            row.get::<String>(0)?.eq_ignore_ascii_case("wal"),
            "inbox requires WAL"
        );
        while rows.next().await?.is_some() {}
        drop(rows);
        conn.execute("PRAGMA synchronous=FULL", ()).await?;
        #[cfg(target_vendor = "apple")]
        conn.execute("PRAGMA fullfsync=ON", ()).await?;
        for (pragma, expected) in [
            ("synchronous", 2),
            #[cfg(target_vendor = "apple")]
            ("fullfsync", 1),
        ] {
            let mut rows = conn.query(format!("PRAGMA {pragma}"), ()).await?;
            ensure!(
                rows.next()
                    .await?
                    .ok_or_else(|| anyhow!("inbox durability unavailable"))?
                    .get::<i64>(0)?
                    == expected,
                "inbox durability setting not effective"
            );
        }
        initialize_v1(&conn).await?;
        Ok(Self {
            conn,
            _db: db,
            _lock: crate::files::LockedFile(lock),
        })
    }

    async fn get<T: DeserializeOwned>(&self, kind: &str, id: &str) -> Result<Option<T>> {
        let mut rows = self
            .conn
            .query(
                "SELECT value FROM records WHERE kind=?1 AND id=?2",
                [kind, id],
            )
            .await?;
        rows.next()
            .await?
            .map(|r| Ok(serde_json::from_str(&r.get::<String>(0)?)?))
            .transpose()
    }

    /// Held processing rows for one mailbox, oldest first. This is the
    /// explicit-release query: held rows stay out of the due-work path, so
    /// only a cause-clear signal (a policy change or a session attachment)
    /// reads them back into pending work.
    async fn held_processing_for_mailbox(
        &self,
        node: &PublicKey,
        agent: &PublicKey,
        limit: usize,
    ) -> Result<Vec<Value>> {
        ensure!(limit > 0, "held-work page size must be nonzero");
        ensure!(limit <= 10_000, "held-work page size is too large");
        let limit =
            i64::try_from(limit).map_err(|_| anyhow!("held-work page size is too large"))?;
        // Like the due-work query, the page seeks the state index: held rows
        // are a handful among the mailbox's retained history.
        let node = serde_json::to_string(node)?;
        let agent = serde_json::to_string(agent)?;
        let mut rows = self
            .conn
            .query(HELD_PROCESSING_SQL, turso::params![node, agent, limit])
            .await?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().await? {
            result.push(serde_json::from_str(&row.get::<String>(0)?)?);
        }
        Ok(result)
    }

    async fn list<T: DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        let mut rows = self
            .conn
            .query(
                "SELECT value FROM records WHERE kind=?1 ORDER BY id",
                [kind],
            )
            .await?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().await? {
            result.push(serde_json::from_str(&row.get::<String>(0)?)?);
        }
        Ok(result)
    }
    /// Due pending/retry-wait records for one mailbox ordered by their
    /// effective due time. Each active state is one seek of the state index,
    /// so finished history is never read; the recipient and due predicates
    /// filter the few active rows. `unnotified_only` excludes
    /// notified-but-unfetched rows (the live-session notice query); the claim
    /// and mailbox-due queries keep them, because a notified message still
    /// needs its pickup. With `notified_session` set, a row notified to a
    /// different session still matches, so a replacement session is told
    /// again.
    async fn due_processing_for_mailbox(
        &self,
        now_ms: u64,
        node: &PublicKey,
        agent: &PublicKey,
        limit: usize,
        unnotified_only: bool,
        notified_session: Option<&str>,
    ) -> Result<Vec<Value>> {
        ensure!(limit > 0, "due-work page size must be nonzero");
        ensure!(limit <= 10_000, "due-work page size is too large");
        let now_ms =
            i64::try_from(now_ms).map_err(|_| anyhow!("due-work timestamp is out of range"))?;
        let page = limit;
        let limit = i64::try_from(limit).map_err(|_| anyhow!("due-work page is too large"))?;
        // Public keys serialize as JSON arrays, so the matching `json_extract`
        // text is the serialized parameter, the same comparison the directory
        // change query uses.
        let node = serde_json::to_string(node)?;
        let agent = serde_json::to_string(agent)?;
        let sql = due_processing_sql(unnotified_only, notified_session.is_some());
        let mut due = Vec::new();
        for state in DUE_PROCESSING_STATES {
            // libsql rejects a bound parameter the statement does not
            // reference, so the sixth parameter exists only when the
            // predicate uses it.
            let mut rows = if unnotified_only && notified_session.is_some() {
                self.conn
                    .query(
                        &sql,
                        turso::params![
                            node.clone(),
                            agent.clone(),
                            now_ms,
                            limit,
                            state,
                            notified_session
                        ],
                    )
                    .await?
            } else {
                self.conn
                    .query(
                        &sql,
                        turso::params![node.clone(), agent.clone(), now_ms, limit, state],
                    )
                    .await?
            };
            while let Some(row) = rows.next().await? {
                due.push((
                    row.get::<i64>(0)?,
                    row.get::<String>(1)?,
                    row.get::<String>(2)?,
                ));
            }
        }
        // Each state's page is already ordered; merging keeps the oldest due
        // rows across both, with the message id breaking ties.
        due.sort_unstable_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
        due.truncate(page);
        due.into_iter()
            .map(|(_, _, value)| Ok(serde_json::from_str(&value)?))
            .collect()
    }

    async fn active_runs(&self) -> Result<Vec<Value>> {
        let mut rows = self
            .conn
            .query(
                "SELECT value FROM records WHERE kind='mailbox_run' \
                 AND json_extract(value,'$.current_attempt') IS NOT NULL ORDER BY id",
                (),
            )
            .await?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().await? {
            result.push(serde_json::from_str(&row.get::<String>(0)?)?);
        }
        Ok(result)
    }

    /// Outgoing-state rows in one of the given states, optionally limited to
    /// forwarded rows without an observation. The state names come from a
    /// closed enum, never from message data; the character check keeps a
    /// future caller from splicing arbitrary SQL into the literal list.
    async fn outgoing_in_states(
        &self,
        states: &[String],
        unobserved_only: bool,
    ) -> Result<Vec<Value>> {
        ensure!(!states.is_empty(), "outgoing-state scan needs a state");
        ensure!(
            states.iter().all(|state| {
                !state.is_empty()
                    && state.len() <= 32
                    && state
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_')
            }),
            "outgoing-state scan names an invalid state"
        );
        let literals = states
            .iter()
            .map(|state| format!("'{state}'"))
            .collect::<Vec<_>>()
            .join(",");
        let observed = if unobserved_only {
            " AND json_extract(value,'$.observed') IS NULL"
        } else {
            ""
        };
        let sql = format!(
            "SELECT value FROM records WHERE kind='outgoing_state' \
             AND json_valid(value) \
             AND json_extract(value,'$.state') IN ({literals}){observed} ORDER BY id"
        );
        let mut rows = self.conn.query(sql, ()).await?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().await? {
            result.push(serde_json::from_str(&row.get::<String>(0)?)?);
        }
        Ok(result)
    }

    async fn put(&self, kind: &str, id: &str, value: &impl Serialize) -> Result<()> {
        self.conn.execute("INSERT INTO records VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO UPDATE SET value=excluded.value", [kind.to_owned(),id.to_owned(),serde_json::to_string(value)?]).await?;
        Ok(())
    }

    async fn delete(&self, kind: &str, id: &str) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM records WHERE kind = ?1 AND id = ?2",
                turso::params![kind.to_owned(), id.to_owned()],
            )
            .await?;
        Ok(())
    }

    async fn v1_transaction(&self, writes: &[SqlWrite], events: &[EventDraft]) -> Result<Vec<u64>> {
        self.conn.execute("BEGIN IMMEDIATE", ()).await?;
        let result: Result<Vec<u64>> = async {
            check_attempt_immutability(self, writes).await?;
            check_retained_records(self, writes).await?;
            for write in writes {
                if write.record.is_none() {
                    self.delete(write.kind, &write.id).await?;
                    continue;
                }
                if write.create_only
                    && let Some(existing) = self.get::<Value>(write.kind, &write.id).await?
                {
                    ensure!(
                        existing == write.value,
                        "{} record {} conflicts with retained state",
                        write.kind,
                        write.id
                    );
                    continue;
                }
                self.put(write.kind, &write.id, &write.value).await?;
            }
            check_terminal_dispositions(self, writes).await?;
            self.append_events(events).await
        }
        .await;
        match result {
            Ok(sequences) => {
                self.conn.execute("COMMIT", ()).await?;
                Ok(sequences)
            }
            Err(error) => {
                let _ = self.conn.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    async fn append_events(&self, events: &[EventDraft]) -> Result<Vec<u64>> {
        let start = self.meta_value(EVENT_SEQUENCE_KEY).await?;
        let mut sequences = Vec::with_capacity(events.len());
        for (index, event) in events.iter().enumerate() {
            let offset =
                i64::try_from(index + 1).map_err(|_| anyhow!("event batch is too large"))?;
            let sequence = start
                .checked_add(offset)
                .ok_or_else(|| anyhow!("event sequence exhausted"))?;
            let created_at_ms = i64::try_from(event.created_at_ms)
                .map_err(|_| anyhow!("event timestamp is out of range"))?;
            self.conn
                .execute(
                    "INSERT INTO v1_events(sequence,event_id,principal,message_id,attempt_id,created_at_ms,payload) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    turso::params![
                        sequence,
                        event.event_id.clone(),
                        serde_json::to_string(&serde_json::to_value(event.principal)?)?,
                        event.message_id.clone(),
                        event.attempt_id.clone(),
                        created_at_ms,
                        serde_json::to_string(&serde_json::to_value(&event.payload)?)?,
                    ],
                )
                .await?;
            sequences.push(u64::try_from(sequence).unwrap_or_default());
        }
        self.set_meta(EVENT_SEQUENCE_KEY, start + events.len() as i64)
            .await?;
        Ok(sequences)
    }

    async fn events_after(
        &self,
        cursor: u64,
        limit: usize,
        principal: Option<&PrincipalScope>,
    ) -> Result<Vec<Event>> {
        ensure!(limit > 0, "event page size must be nonzero");
        ensure!(
            limit <= crate::messaging::v1::events::MAX_EVENT_PAGE,
            "event page size exceeds the maximum"
        );
        let cursor = i64::try_from(cursor).map_err(|_| anyhow!("event cursor is out of range"))?;
        let limit = i64::try_from(limit).map_err(|_| anyhow!("event page is too large"))?;
        let mut result = Vec::new();
        match principal {
            Some(principal) => {
                let mut rows = self
                    .conn
                    .query(
                        "SELECT sequence,event_id,principal,message_id,attempt_id,created_at_ms,payload FROM v1_events WHERE sequence > ?1 AND principal = ?2 ORDER BY sequence ASC LIMIT ?3",
                        turso::params![cursor, serde_json::to_string(&serde_json::to_value(principal)?)?, limit],
                    )
                    .await?;
                while let Some(row) = rows.next().await? {
                    result.push(decode_event(&row)?);
                }
            }
            None => {
                let mut rows = self
                    .conn
                    .query(
                        "SELECT sequence,event_id,principal,message_id,attempt_id,created_at_ms,payload FROM v1_events WHERE sequence > ?1 ORDER BY sequence ASC LIMIT ?2",
                        turso::params![cursor, limit],
                    )
                    .await?;
                while let Some(row) = rows.next().await? {
                    result.push(decode_event(&row)?);
                }
            }
        }
        Ok(result)
    }

    /// Retained directory changes for one owning node above `cursor`, ordered
    /// by change sequence. The event payload is the sequencing record; the
    /// signed descriptor bytes are retained separately per change.
    async fn directory_changes_after(
        &self,
        node: &PublicKey,
        cursor: u64,
        limit: usize,
    ) -> Result<Vec<Event>> {
        ensure!(limit > 0, "directory page size must be nonzero");
        ensure!(
            limit <= crate::messaging::v1::events::MAX_EVENT_PAGE,
            "directory page size exceeds the maximum"
        );
        let cursor =
            i64::try_from(cursor).map_err(|_| anyhow!("directory cursor is out of range"))?;
        let limit = i64::try_from(limit).map_err(|_| anyhow!("directory page is too large"))?;
        let node = serde_json::to_string(node)?;
        let mut result = Vec::new();
        let mut rows = self
            .conn
            .query(
                "SELECT sequence,event_id,principal,message_id,attempt_id,created_at_ms,payload FROM v1_events \
                 WHERE json_extract(payload,'$.event') = 'directory_changed' \
                 AND json_extract(payload,'$.node') = ?1 \
                 AND json_extract(payload,'$.change_sequence') > ?2 \
                 ORDER BY json_extract(payload,'$.change_sequence') ASC LIMIT ?3",
                turso::params![node, cursor, limit],
            )
            .await?;
        while let Some(row) = rows.next().await? {
            result.push(decode_event(&row)?);
        }
        Ok(result)
    }

    async fn retention(&self) -> Result<EventRetention> {
        let minimum_retained_cursor = self.meta_value(RETAINED_CURSOR_KEY).await?;
        let latest_sequence = self.meta_value(EVENT_SEQUENCE_KEY).await?;
        Ok(EventRetention {
            minimum_retained_cursor: u64::try_from(minimum_retained_cursor).unwrap_or_default(),
            latest_sequence: u64::try_from(latest_sequence).unwrap_or_default(),
        })
    }

    async fn prune(
        &self,
        now_ms: u64,
        minimum_retained_sequence: Option<u64>,
        limit: usize,
    ) -> Result<PruneOutcome> {
        ensure!(limit > 0, "event prune batch must be nonzero");
        ensure!(
            limit <= MAX_EVENT_PRUNE_BATCH,
            "event prune batch exceeds the maximum"
        );
        let cutoff = now_ms.saturating_sub(EVENT_RETENTION_MS);
        // The explicit floor protects sequences a consumer still needs.
        let floor = match minimum_retained_sequence {
            Some(value) => {
                i64::try_from(value).map_err(|_| anyhow!("retained cursor is out of range"))?
            }
            None => i64::MAX,
        };
        let cutoff =
            i64::try_from(cutoff).map_err(|_| anyhow!("retention cutoff is out of range"))?;
        let limit = i64::try_from(limit).map_err(|_| anyhow!("event prune batch is too large"))?;
        self.conn.execute("BEGIN IMMEDIATE", ()).await?;
        let result: Result<PruneOutcome> = async {
            // Only the first `limit` aged sequences are pruned. The prefix must
            // stay contiguous, so the highest pruned sequence is the maximum
            // of that bounded oldest set.
            let mut rows = self
                .conn
                .query(
                    "SELECT COALESCE(MAX(sequence),0) FROM (SELECT sequence FROM v1_events \
                     WHERE created_at_ms < ?1 AND sequence < ?2 ORDER BY sequence ASC LIMIT ?3)",
                    turso::params![cutoff, floor, limit],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or_else(|| anyhow!("store metadata query returned no row"))?;
            let pruned_through: i64 = row.get(0)?;
            if pruned_through <= 0 {
                let cursor = self.meta_value(RETAINED_CURSOR_KEY).await?;
                return Ok(PruneOutcome {
                    pruned: 0,
                    minimum_retained_cursor: u64::try_from(cursor).unwrap_or_default(),
                });
            }
            let mut rows = self
                .conn
                .query(
                    "SELECT COUNT(*) FROM v1_events WHERE sequence <= ?1",
                    [pruned_through],
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or_else(|| anyhow!("store metadata query returned no row"))?;
            let pruned = u64::try_from(row.get::<i64>(0)?).unwrap_or_default();
            // Directory change records below the pruned event history can no
            // longer be served: a page request that would need them falls
            // back to the authenticated snapshot. Retaining them would grow
            // without bound and could not be addressed by any page. Removed
            // mailbox tombstones live in `directory_entry`, not here, and are
            // never touched.
            prune_directory_change_records(self, pruned_through).await?;
            self.conn
                .execute(
                    "DELETE FROM v1_events WHERE sequence <= ?1",
                    [pruned_through],
                )
                .await?;
            let previous = self.meta_value(RETAINED_CURSOR_KEY).await?;
            let cursor = previous.max(pruned_through);
            self.set_meta(RETAINED_CURSOR_KEY, cursor).await?;
            Ok(PruneOutcome {
                pruned,
                minimum_retained_cursor: u64::try_from(cursor).unwrap_or_default(),
            })
        }
        .await;
        match result {
            Ok(outcome) => {
                self.conn.execute("COMMIT", ()).await?;
                Ok(outcome)
            }
            Err(error) => {
                let _ = self.conn.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    /// Retained incoming envelopes for one destination mailbox. One
    /// `processing` row is committed atomically with every accepted incoming
    /// envelope, so its count is the mailbox's retained-envelope count; the
    /// existing recipient index scopes the scan to that mailbox.
    async fn retained_envelopes(&self, destination: &Destination) -> Result<u64> {
        let count: i64 = match destination {
            Destination::Mailbox { node, agent } => {
                let node = serde_json::to_string(node)?;
                let mut rows = self
                    .conn
                    .query(
                        "SELECT COUNT(*) FROM records WHERE kind = ?1 \
                         AND json_extract(value,'$.recipient.kind') = 'mailbox' \
                         AND json_extract(value,'$.recipient.node') = ?2 \
                         AND json_extract(value,'$.recipient.agent') = ?3",
                        turso::params![Processing::KIND, node, serde_json::to_string(agent)?],
                    )
                    .await?;
                let row = rows
                    .next()
                    .await?
                    .ok_or_else(|| anyhow!("store metadata query returned no row"))?;
                row.get(0)?
            }
            Destination::Owner { node, .. } => {
                let node = serde_json::to_string(node)?;
                let mut rows = self
                    .conn
                    .query(
                        "SELECT COUNT(*) FROM records WHERE kind = ?1 \
                         AND json_extract(value,'$.recipient.kind') = 'owner' \
                         AND json_extract(value,'$.recipient.node') = ?2",
                        turso::params![Processing::KIND, node],
                    )
                    .await?;
                let row = rows
                    .next()
                    .await?
                    .ok_or_else(|| anyhow!("store metadata query returned no row"))?;
                row.get(0)?
            }
        };
        Ok(u64::try_from(count).unwrap_or_default())
    }

    async fn prune_records(&self, now_ms: u64, limit: usize) -> Result<RecordPruneOutcome> {
        ensure!(limit > 0, "record prune batch must be nonzero");
        ensure!(
            limit <= MAX_PRUNE_BATCH_PER_CLASS,
            "record prune batch exceeds the maximum"
        );
        let cutoff = i64::try_from(now_ms.saturating_sub(EVENT_RETENTION_MS))
            .map_err(|_| anyhow!("retention cutoff is out of range"))?;
        let limit = i64::try_from(limit).map_err(|_| anyhow!("prune batch is too large"))?;
        self.conn.execute("BEGIN IMMEDIATE", ()).await?;
        let result: Result<RecordPruneOutcome> = async {
            // Order matters for records that reference another class: a
            // message's terminal disposition is dropped before its
            // disposition, so both can go in the same pass.
            //
            // Deliberately not pruned here:
            // - `directory_entry` removal tombstones: terminal and required so
            //   a stale descriptor cannot resurrect a mailbox; the typed store
            //   guard already refuses to delete one, and their number is
            //   bounded by the mailboxes that were removed.
            // - `directory_sequence`, `directory_cursor` and
            //   `directory_incomplete`: one row per node or peer, not message
            //   growth.
            // - `mailbox_run`, `mailbox_policy`, `local_agent` and
            //   `owner_inbox`: one row per mailbox or agent, owner-controlled.
            // - legacy rows with a zero retention timestamp: written before
            //   retention existed and therefore never age-pruned.
            let conversation_entries = prune_aged(
                self,
                ConversationEntry::KIND,
                CONVERSATION_ENTRY_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let processing =
                prune_aged(self, Processing::KIND, PROCESSING_PREDICATE, cutoff, limit).await?;
            let outgoing_states = prune_aged(
                self,
                "outgoing_state",
                OUTGOING_STATE_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let terminal_dispositions = prune_aged(
                self,
                TerminalDisposition::KIND,
                TERMINAL_DISPOSITION_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let dispositions = prune_aged(
                self,
                Disposition::KIND,
                DISPOSITION_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let operation_results = prune_aged(
                self,
                OperationResult::KIND,
                OPERATION_RESULT_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let pending_cancellations = prune_aged(
                self,
                PendingCancellation::KIND,
                PENDING_CANCELLATION_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let attempts =
                prune_aged(self, Attempt::KIND, ATTEMPT_PREDICATE, cutoff, limit).await?;
            let processing_stops = prune_aged(
                self,
                ProcessingStop::KIND,
                PROCESSING_STOP_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            let fetch_attributions = prune_aged(
                self,
                FetchAttribution::KIND,
                FETCH_ATTRIBUTION_PREDICATE,
                cutoff,
                limit,
            )
            .await?;
            Ok(RecordPruneOutcome {
                conversation_entries,
                processing,
                outgoing_states,
                dispositions,
                terminal_dispositions,
                operation_results,
                pending_cancellations,
                attempts,
                processing_stops,
                fetch_attributions,
            })
        }
        .await;
        match result {
            Ok(outcome) => {
                self.conn.execute("COMMIT", ()).await?;
                Ok(outcome)
            }
            Err(error) => {
                let _ = self.conn.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    async fn meta_value(&self, key: &str) -> Result<i64> {
        let mut rows = self
            .conn
            .query("SELECT value FROM v1_meta WHERE key = ?1", [key])
            .await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| anyhow!("messaging store metadata is missing {key}"))?;
        Ok(row.get(0)?)
    }

    async fn set_meta(&self, key: &str, value: i64) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO v1_meta(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                turso::params![key, value],
            )
            .await?;
        Ok(())
    }
}

/// Drop retained directory change records whose change sequence is at or
/// below the last pruned `DirectoryChanged` event for their owning node. The
/// sequence a page serves is recovered from the retained event; without that
/// event the record is unreachable, and the page path uses a snapshot instead.
async fn prune_directory_change_records(db: &Database, pruned_through: i64) -> Result<()> {
    let mut rows = db
        .conn
        .query(
            "SELECT json_extract(payload,'$.node'), MAX(json_extract(payload,'$.change_sequence')) \
             FROM v1_events \
             WHERE sequence <= ?1 AND json_extract(payload,'$.event') = 'directory_changed' \
             GROUP BY json_extract(payload,'$.node')",
            [pruned_through],
        )
        .await?;
    while let Some(row) = rows.next().await? {
        let node: String = row.get(0)?;
        let change_sequence: i64 = row.get(1)?;
        db.conn
            .execute(
                "DELETE FROM records WHERE kind = ?1 \
                 AND json_extract(value,'$.node') = ?2 \
                 AND json_extract(value,'$.change_sequence') <= ?3",
                turso::params!["directory_change", node, change_sequence],
            )
            .await?;
    }
    Ok(())
}

/// Delete at most `limit` records of one `kind` matching a terminal-and-aged
/// predicate. `predicate` may reference the outer row as `records.id` /
/// `records.value` (the kind literals inside it are the store's own record
/// kinds) and uses `?2` for the cutoff. Deletion stays inside the caller's
/// transaction.
async fn prune_aged(
    db: &Database,
    kind: &str,
    predicate: &str,
    cutoff: i64,
    limit: i64,
) -> Result<u64> {
    let sql = format!("SELECT id FROM records WHERE kind = ?1 AND ({predicate}) LIMIT ?3");
    let mut rows = db
        .conn
        .query(&sql, turso::params![kind.to_owned(), cutoff, limit])
        .await?;
    let mut ids = Vec::new();
    while let Some(row) = rows.next().await? {
        ids.push(row.get::<String>(0)?);
    }
    drop(rows);
    for id in &ids {
        db.delete(kind, id).await?;
    }
    Ok(u64::try_from(ids.len()).unwrap_or_default())
}

/// A conversation entry is prunable only when its local acceptance time is
/// known and past the horizon and every related record is terminal (or
/// absent). `COALESCE(...,'')` keeps an unreadable state out of the terminal
/// set, so a corrupt row cannot cause its message to be discarded.
const CONVERSATION_ENTRY_PREDICATE: &str = "
    json_extract(value,'$.retained_at_ms') > 0
    AND json_extract(value,'$.retained_at_ms') < ?2
    AND NOT EXISTS (SELECT 1 FROM records p
        WHERE p.kind='processing' AND p.id=records.id
          AND COALESCE(json_extract(p.value,'$.state'),'') NOT IN ('finished','stopped'))
    AND NOT EXISTS (SELECT 1 FROM records o
        WHERE o.kind='outgoing_state' AND o.id=records.id
          AND COALESCE(json_extract(o.value,'$.state'),'') NOT IN ('forwarded','unaccepted','cancelled'))
";

/// Only finished/stopped processing ages out. There is no separate completion
/// timestamp, so the later of the first pickup and the first eligibility time
/// is the conservative anchor: a record is never pruned before 30 days after
/// its last known local activity.
const PROCESSING_PREDICATE: &str = "
    json_extract(value,'$.state') IN ('finished','stopped')
    AND COALESCE(json_extract(value,'$.fetched_at_ms'), json_extract(value,'$.first_eligible_ms'), 0) > 0
    AND COALESCE(json_extract(value,'$.fetched_at_ms'), json_extract(value,'$.first_eligible_ms'), 0) < ?2
";

/// Durable acceptance ends sender responsibility, so forwarded rows age out
/// with their unaccepted and cancelled peers. `retained`, `submitting` and
/// `cancel_pending` are unfinished forwarding and cancellation work that the
/// sender store owns across restarts; they are never pruned here. A
/// `cancel_pending` row is settled by the cancellation pass within the
/// three-day forwarding window, after which it is `cancelled` or `unaccepted`.
const OUTGOING_STATE_PREDICATE: &str = "
    json_extract(value,'$.state') IN ('forwarded','unaccepted','cancelled')
    AND json_extract(value,'$.updated_at_ms') > 0
    AND json_extract(value,'$.updated_at_ms') < ?2
";

/// A terminal disposition is only addressable through its retained message;
/// once the message entry is gone it can never be served.
const TERMINAL_DISPOSITION_PREDICATE: &str = "
    NOT EXISTS (SELECT 1 FROM records e
        WHERE e.kind='conversation_entry' AND e.id=records.id)
";

/// The same rule for one observation: it is pruned after its message entry and
/// after the terminal disposition that names it, so a reply's terminal
/// evidence is never removed before the message it belongs to.
const DISPOSITION_PREDICATE: &str = "
    NOT EXISTS (SELECT 1 FROM records e
        WHERE e.kind='conversation_entry' AND e.id=json_extract(records.value,'$.message_id'))
    AND NOT EXISTS (SELECT 1 FROM records t
        WHERE t.kind='terminal_disposition' AND t.id=json_extract(records.value,'$.message_id'))
";

/// Operation results carry their own completion time; the exact-command
/// idempotency window is the retention horizon.
const OPERATION_RESULT_PREDICATE: &str = "
    json_extract(value,'$.completed_at_ms') > 0
    AND json_extract(value,'$.completed_at_ms') < ?2
";

/// A cancellation retained before its message arrived refuses delayed
/// submissions. It is only removed after the horizon; the author's forwarding
/// window is three days, so a delayed envelope that could still be refused
/// never outlives the record.
const PENDING_CANCELLATION_PREDICATE: &str = "
    json_extract(value,'$.created_at_ms') > 0
    AND json_extract(value,'$.created_at_ms') < ?2
";

/// Terminal and admission-failed attempts age out once no live processing
/// claim or mailbox run names them. A `reconciliation_required` attempt is
/// active work and never matches.
const ATTEMPT_PREDICATE: &str = "
    json_extract(value,'$.outcome.state') IN ('terminal','admission_failed')
    AND COALESCE(
        json_extract(value,'$.outcome.terminal.finished_at_ms'),
        json_extract(value,'$.outcome.terminal.accepted_at_ms'),
        json_extract(value,'$.outcome.failure.at_ms'),
        json_extract(value,'$.last_failure.at_ms'), 0) > 0
    AND COALESCE(
        json_extract(value,'$.outcome.terminal.finished_at_ms'),
        json_extract(value,'$.outcome.terminal.accepted_at_ms'),
        json_extract(value,'$.outcome.failure.at_ms'),
        json_extract(value,'$.last_failure.at_ms'), 0) < ?2
    AND NOT EXISTS (SELECT 1 FROM records p
        WHERE p.kind='processing' AND json_extract(p.value,'$.current_attempt')=records.id)
    AND NOT EXISTS (SELECT 1 FROM records r
        WHERE r.kind='mailbox_run' AND json_extract(r.value,'$.current_attempt')=records.id)
";

/// A stop only suppresses further automatic attempts for a message that is
/// still live; once its processing is terminal (or gone) the stop has no
/// effect and ages out.
const PROCESSING_STOP_PREDICATE: &str = "
    json_extract(value,'$.requested_at_ms') > 0
    AND json_extract(value,'$.requested_at_ms') < ?2
    AND NOT EXISTS (SELECT 1 FROM records p
        WHERE p.kind='processing' AND p.id=records.id
          AND COALESCE(json_extract(p.value,'$.state'),'') NOT IN ('finished','stopped'))
";

/// Attempt-scoped pickup evidence follows the message and attempt it belongs
/// to; its own local pickup time is the age anchor. A still-active attempt
/// keeps its attribution however old the pickup is: settlement reads it to
/// separate a fetched hand-off from an incomplete one.
const FETCH_ATTRIBUTION_PREDICATE: &str = "
    json_extract(value,'$.fetched_at_ms') > 0
    AND json_extract(value,'$.fetched_at_ms') < ?2
    AND NOT EXISTS (SELECT 1 FROM records a
        WHERE a.kind='attempt' AND a.id=json_extract(records.value,'$.attempt_id')
          AND COALESCE(json_extract(a.value,'$.outcome.state'),'') NOT IN ('terminal','admission_failed'))
";

/// Create or validate the v1 schema. Called under the exclusive store lock
/// while the connection owner is starting.
async fn initialize_v1(conn: &turso::Connection) -> Result<()> {
    let tables = list_tables(conn).await?;
    let marker = if tables.iter().any(|table| table == "records") {
        read_marker(conn).await?
    } else {
        None
    };
    if let Some(marker) = marker {
        ensure!(
            marker == crate::messaging::v1::FORMAT_MARKER,
            "incompatible messaging store marker {marker:?}; expected {:?}",
            crate::messaging::v1::FORMAT_MARKER
        );
        create_schema(conn).await?;
        ensure_metadata(conn).await?;
        return Ok(());
    }
    // No marker: only a known empty schema may be initialized. This accepts a
    // fresh file, a freshly created legacy database with no rows, and a
    // previous initialization interrupted before it committed its marker.
    let known = ["records", EVENTS_TABLE, META_TABLE];
    ensure!(
        tables.iter().all(|table| known.contains(&table.as_str())),
        "messaging store has no {:?} marker and an unknown schema: {tables:?}",
        crate::messaging::v1::FORMAT_MARKER
    );
    for table in &tables {
        ensure!(
            table_count(conn, table).await? == 0,
            "messaging store has no {:?} marker but is not empty; refusing to initialize",
            crate::messaging::v1::FORMAT_MARKER
        );
    }
    create_schema(conn).await?;
    seed_metadata(conn).await
}

async fn list_tables(conn: &turso::Connection) -> Result<Vec<String>> {
    let mut rows = conn
        .query(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            (),
        )
        .await?;
    let mut tables = Vec::new();
    while let Some(row) = rows.next().await? {
        tables.push(row.get::<String>(0)?);
    }
    Ok(tables)
}

async fn table_count(conn: &turso::Connection, table: &str) -> Result<u64> {
    let name = table.replace('"', "\"\"");
    let mut rows = conn
        .query(format!("SELECT COUNT(*) FROM \"{name}\""), ())
        .await?;
    let row = rows
        .next()
        .await?
        .ok_or_else(|| anyhow!("store metadata query returned no row"))?;
    Ok(u64::try_from(row.get::<i64>(0)?).unwrap_or(0))
}

async fn read_marker(conn: &turso::Connection) -> Result<Option<String>> {
    let mut rows = conn
        .query(
            "SELECT value FROM records WHERE kind=?1 AND id=?2",
            [MARKER_KIND, MARKER_ID],
        )
        .await?;
    let Some(row) = rows.next().await? else {
        return Ok(None);
    };
    let encoded: String = row.get(0)?;
    let marker: String = serde_json::from_str(&encoded)
        .map_err(|_| anyhow!("messaging store marker is malformed"))?;
    Ok(Some(marker))
}

async fn create_schema(conn: &turso::Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(kind,id))",
        (),
    )
    .await?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS v1_events (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, principal TEXT NOT NULL, message_id TEXT, attempt_id TEXT, created_at_ms INTEGER NOT NULL, payload TEXT NOT NULL)",
        (),
    )
    .await?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS v1_events_created ON v1_events(created_at_ms)",
        (),
    )
    .await?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS v1_events_principal ON v1_events(principal,sequence)",
        (),
    )
    .await?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS v1_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)",
        (),
    )
    .await?;
    // Due-work and conversation scans stay indexed as records accumulate.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS records_conversation ON records(kind,json_extract(value,'$.conversation_id'))",
        (),
    )
    .await?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS records_next_due ON records(kind,json_extract(value,'$.next_due_ms'))",
        (),
    )
    .await?;
    // The store's planner seeks only the first expression of this index (the
    // recipient node, shared by every local mailbox), so the due and held
    // pages use the state index instead.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS records_recipient_due ON records(kind,json_extract(value,'$.recipient.node'),json_extract(value,'$.recipient.agent'))",
        (),
    )
    .await?;
    // Sender work probes a small closed set of outgoing states on every tick,
    // and the scheduler's due and held pages seek active processing states
    // through it. Terminal history must not grow those scans.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS records_outgoing_state ON records(kind,json_extract(value,'$.state'))",
        (),
    )
    .await?;
    Ok(())
}

async fn seed_metadata(conn: &turso::Connection) -> Result<()> {
    conn.execute("BEGIN IMMEDIATE", ()).await?;
    let marker = serde_json::to_string(crate::messaging::v1::FORMAT_MARKER)?;
    let result: Result<()> = async {
        conn.execute(
            "INSERT INTO records(kind,id,value) VALUES (?1,?2,?3)",
            [MARKER_KIND, MARKER_ID, marker.as_str()],
        )
        .await?;
        conn.execute(
            "INSERT INTO v1_meta(key,value) VALUES (?1,0)",
            [EVENT_SEQUENCE_KEY],
        )
        .await?;
        conn.execute(
            "INSERT INTO v1_meta(key,value) VALUES (?1,0)",
            [RETAINED_CURSOR_KEY],
        )
        .await?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        let _ = conn.execute("ROLLBACK", ()).await;
        return Err(error);
    }
    conn.execute("COMMIT", ()).await?;
    Ok(())
}

/// Restore missing metadata for a store whose marker proves its format. The
/// event sequence resumes above any retained event so a partially lost meta
/// table cannot reuse a sequence.
async fn ensure_metadata(conn: &turso::Connection) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO v1_meta(key,value) SELECT ?1, COALESCE(MAX(sequence),0) FROM v1_events",
        [EVENT_SEQUENCE_KEY],
    )
    .await?;
    conn.execute(
        "INSERT OR IGNORE INTO v1_meta(key,value) VALUES (?1,0)",
        [RETAINED_CURSOR_KEY],
    )
    .await?;
    Ok(())
}

/// The assignment and submission facts of an attempt are immutable once
/// written. Only its outcome and last failure may change, and a known job
/// reference may be attached once but never replaced or cleared.
async fn check_attempt_immutability(db: &Database, writes: &[SqlWrite]) -> Result<()> {
    for write in writes.iter().filter(|write| write.kind == Attempt::KIND) {
        let Some(StoredRecord::Attempt(incoming)) = &write.record else {
            anyhow::bail!("attempt records are not deletable")
        };
        let Some(existing) = db.get::<Value>(Attempt::KIND, &write.id).await? else {
            continue;
        };
        let previous: Attempt = serde_json::from_value(existing)?;
        ensure!(
            previous.attempt_id == incoming.attempt_id
                && previous.mailbox == incoming.mailbox
                && previous.generation == incoming.generation
                && previous.messages == incoming.messages
                && previous.policy_revision == incoming.policy_revision
                && previous.harness == incoming.harness
                && previous.adapter_version == incoming.adapter_version
                && previous.launch_request == incoming.launch_request
                && previous.exec.request_id == incoming.exec.request_id
                && previous.reservation_horizon_ms == incoming.reservation_horizon_ms
                && previous.session == incoming.session,
            "attempt {} conflicts with its immutable launch record",
            previous.attempt_id
        );
        if let Some(job) = &previous.exec.job {
            ensure!(
                incoming.exec.job.as_ref() == Some(job),
                "attempt {} conflicts with its retained job reference",
                previous.attempt_id
            );
        }
    }
    Ok(())
}

/// Idempotent records may be replayed unchanged but never rewritten. A
/// disposition is one authenticated observation, a message has one terminal
/// disposition, an operation id retains one result for one exact request, and
/// a mailbox policy change must advance its revision.
async fn check_retained_records(db: &Database, writes: &[SqlWrite]) -> Result<()> {
    for write in writes {
        if write.record.is_none() {
            // Snapshot replacement may drop a present directory entry, but a
            // terminal removal tombstone is never deleted: otherwise a stale
            // descriptor could resurrect the mailbox on this replica. The
            // incomplete-exchange marker is transient bookkeeping and is
            // deleted when an exchange completes.
            ensure!(
                write.kind == DirectoryEntry::KIND || write.kind == DirectoryIncomplete::KIND,
                "{} records are not deletable",
                write.kind
            );
            if write.kind == DirectoryEntry::KIND
                && let Some(existing) = db.get::<DirectoryEntry>(write.kind, &write.id).await?
            {
                existing.validate()?;
                ensure!(!existing.removed, "a removed directory entry is terminal");
            }
            continue;
        }
        let Some(existing) = db.get::<Value>(write.kind, &write.id).await? else {
            continue;
        };
        if write.kind == Disposition::KIND {
            ensure!(
                existing == write.value,
                "disposition {} is immutable",
                write.id
            );
        } else if write.kind == TerminalDisposition::KIND {
            ensure!(
                existing == write.value,
                "message {} already has a different terminal disposition",
                write.id
            );
        } else if let Some(StoredRecord::OperationResult(incoming)) = &write.record {
            let previous: OperationResult = serde_json::from_value(existing)?;
            ensure!(
                previous.request_digest == incoming.request_digest,
                "operation {} was reused with different arguments",
                write.id
            );
            ensure!(
                previous == **incoming,
                "operation {} conflicts with its retained result",
                write.id
            );
        } else if let Some(StoredRecord::MailboxPolicy(incoming)) = &write.record {
            let previous: MailboxPolicy = serde_json::from_value(existing)?;
            ensure!(
                previous == **incoming || incoming.revision > previous.revision,
                "mailbox policy revision must increase"
            );
        } else if let Some(StoredRecord::DirectoryEntry(incoming)) = &write.record {
            // The host admission function is the primary check; this repeats
            // its terminal-removal and revision rules inside the transaction
            // so another writer cannot bypass them.
            let previous: DirectoryEntry = serde_json::from_value(existing)?;
            ensure!(
                previous.node == incoming.node && previous.mailbox == incoming.mailbox,
                "directory entry identity is immutable"
            );
            if previous.removed {
                ensure!(
                    **incoming == previous,
                    "a removed directory entry is terminal"
                );
            } else {
                ensure!(
                    incoming.descriptor_revision >= previous.descriptor_revision,
                    "directory descriptor revision must increase"
                );
                ensure!(
                    incoming.change_sequence >= previous.change_sequence,
                    "directory change sequence must not regress"
                );
                if incoming.descriptor_revision == previous.descriptor_revision {
                    ensure!(
                        **incoming == previous,
                        "equal directory descriptor revision conflict"
                    );
                }
            }
        } else if let Some(StoredRecord::DirectorySequence(incoming)) = &write.record {
            let previous: DirectorySequence = serde_json::from_value(existing)?;
            ensure!(
                previous.node == incoming.node && incoming.last_sequence > previous.last_sequence,
                "directory change sequence must increase"
            );
        }
    }
    Ok(())
}

/// A terminal disposition must reference exactly one retained final or
/// no-action disposition for the same message. The check runs inside the
/// transaction that writes it, so a racing disposition cannot invalidate it.
async fn check_terminal_dispositions(db: &Database, writes: &[SqlWrite]) -> Result<()> {
    for write in writes
        .iter()
        .filter(|write| write.kind == TerminalDisposition::KIND)
    {
        let Some(StoredRecord::TerminalDisposition(terminal)) = &write.record else {
            anyhow::bail!("terminal disposition records are not deletable")
        };
        terminal.validate()?;
        let value = db
            .get::<Value>(Disposition::KIND, &terminal.disposition_id)
            .await?
            .ok_or_else(|| anyhow!("terminal disposition references a missing disposition"))?;
        let disposition: Disposition = serde_json::from_value(value)?;
        disposition.validate()?;
        ensure!(
            disposition.message_id == terminal.message_id,
            "terminal disposition references another message"
        );
        ensure!(
            matches!(
                disposition.kind,
                DispositionKind::Final | DispositionKind::NoAction | DispositionKind::Cleared
            ),
            "terminal disposition must reference a terminal disposition"
        );
    }
    Ok(())
}

fn decode_event(row: &turso::Row) -> Result<Event> {
    let sequence: i64 = row.get(0)?;
    let principal: String = row.get(2)?;
    let created_at_ms: i64 = row.get(5)?;
    let payload: String = row.get(6)?;
    let event = Event {
        schema_version: RECORD_SCHEMA_VERSION,
        sequence: u64::try_from(sequence)
            .map_err(|_| anyhow!("stored event sequence is invalid"))?,
        event_id: row.get(1)?,
        principal: serde_json::from_str(&principal)
            .map_err(|_| anyhow!("stored event principal is malformed"))?,
        message_id: row.get(3)?,
        attempt_id: row.get(4)?,
        created_at_ms: u64::try_from(created_at_ms)
            .map_err(|_| anyhow!("stored event timestamp is invalid"))?,
        payload: serde_json::from_str(&payload)
            .map_err(|_| anyhow!("stored event payload is malformed"))?,
    };
    event.validate()?;
    Ok(event)
}
