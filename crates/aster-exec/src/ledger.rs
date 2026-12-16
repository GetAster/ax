//! API-owned request-ID reservation. A retry never silently starts a new job.

use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Mutex;

/// Maximum active reservations admitted by a ledger at a time.
pub const MAX_ACTIVE_JOBS: usize = 32;
/// Maximum retained request records after age-based pruning.
pub const MAX_RETAINED_REQUESTS: usize = 65_536;
const REQUESTS: TableDefinition<&str, &[u8]> = TableDefinition::new("exec_requests_v1");

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Durable state of a submission reservation.
pub enum ReservationPhase {
    /// Reserved before the API records durable acceptance.
    Preparing,
    /// Durably accepted and tracked until a terminal transition.
    Accepted,
    /// Finished or refused with a retained outcome for exact replay.
    Terminal,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Retained binding of one caller request to a single job and digest.
pub struct Reservation {
    /// Job identifier allocated for this request.
    pub job_id: String,
    /// Canonical digest used to refuse retries with different inputs.
    pub digest: [u8; 32],
    /// Current reservation phase.
    pub phase: ReservationPhase,
    /// Time recorded for admission, in Unix milliseconds.
    pub accepted_at_ms: u64,
    /// Terminal transition time in Unix milliseconds, when recorded.
    pub terminal_at_ms: Option<u64>,
    /// Requested capture limit. Retained for compatibility with existing ledgers;
    /// this does not reserve disk space.
    #[serde(default = "legacy_output_limit")]
    pub output_limit_bytes: u64,
    /// Stable request-admission failure. This is a request tombstone, not a
    /// claim that an ambiguously launched helper process has terminated.
    #[serde(default)]
    pub admission_error: Option<crate::contract::ExecErrorV1>,
}

fn legacy_output_limit() -> u64 {
    crate::contract::MAX_OUTPUT_BYTES
}

#[derive(Debug)]
/// Failure to reserve, read or change a submission record.
pub enum LedgerError {
    /// The durable ledger could not read, decode or commit its state.
    Storage(String),
    /// The caller reused a request ID for different inputs.
    Conflict,
    /// The requested reservation does not exist.
    Missing,
    /// The requested phase change would violate the reservation lifecycle.
    InvalidTransition,
    /// Admission would exceed the number of active jobs.
    ActiveCapacity {
        /// Count of active jobs before the attempted admission.
        active: usize,
        /// Maximum active jobs allowed.
        limit: usize,
    },
    /// Admission would exceed the retained request count.
    RequestCapacity {
        /// Count of retained submissions after pruning.
        retained: usize,
        /// Maximum retained submissions allowed.
        limit: usize,
    },
    /// The request exceeds the maximum output budget.
    OutputLimit {
        /// Requested capture budget, in bytes.
        requested: u64,
        /// Maximum capture budget, in bytes.
        limit: u64,
    },
}
impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(message) => write!(f, "request ledger storage: {message}"),
            Self::Conflict => f.write_str("request ID reused with different content"),
            Self::Missing => f.write_str("request reservation is missing"),
            Self::InvalidTransition => f.write_str("invalid request reservation transition"),
            Self::ActiveCapacity { active, limit } => write!(
                f,
                "Active job limit reached: active={active} limit={limit} requested=1"
            ),
            Self::RequestCapacity { retained, limit } => write!(
                f,
                "Request history limit reached: retained={retained} limit={limit} requested=1"
            ),
            Self::OutputLimit { requested, limit } => write!(
                f,
                "Output capture limit exceeded: requested={requested} limit={limit}"
            ),
        }
    }
}
impl std::error::Error for LedgerError {}
fn storage(error: impl std::fmt::Display) -> LedgerError {
    LedgerError::Storage(error.to_string())
}

/// Persistent request-ID reservations and admission capacity for one service.
pub struct RequestLedger {
    database: redb::Database,
    /// Serializes reserve/prune and holds an in-memory mirror of the table,
    /// so the periodic reconcile and each submit's capacity checks are
    /// O(active) instead of scanning and serde-parsing the whole history.
    gate: Mutex<LedgerGate>,
}

/// In-memory shape of the ledger, rebuilt on open and kept in step with every
/// mutation through [`RequestLedger`]. Tests that fill the table directly
/// (simulating a ledger written by an older version) call the test-only
/// `RequestLedger::refresh_gate` to resynchronize the mirror.
#[derive(Default)]
struct LedgerGate {
    /// Keys whose reservation is not Terminal. Bounded by
    /// [`MAX_ACTIVE_JOBS`] plus reservations stuck before their launch
    /// boundary, which settle through `abandon_accepted`.
    non_terminal: BTreeSet<String>,
    /// Total non-expired rows, for the retained-request cap.
    retained: usize,
    /// Terminal rows grouped by `terminal_at_ms`; the first key is the
    /// earliest expiry, so pruning can skip scanning while nothing is due.
    /// A terminal row without a timestamp lands in the `u64::MAX` bucket,
    /// matching `expired`, which never expires it.
    terminal_buckets: BTreeMap<u64, usize>,
}

impl LedgerGate {
    /// Recompute the mirror from the table (startup and drift recovery).
    fn rebuild(
        &mut self,
        table: &impl ReadableTable<&'static str, &'static [u8]>,
    ) -> Result<(), LedgerError> {
        self.non_terminal.clear();
        self.retained = 0;
        self.terminal_buckets.clear();
        for entry in table.iter().map_err(storage)? {
            let (key, value) = entry.map_err(storage)?;
            let reservation: Reservation =
                serde_json::from_slice(value.value()).map_err(storage)?;
            self.retained += 1;
            if reservation.phase == ReservationPhase::Terminal {
                let at = reservation.terminal_at_ms.unwrap_or(u64::MAX);
                *self.terminal_buckets.entry(at).or_default() += 1;
            } else {
                self.non_terminal.insert(key.value().to_owned());
            }
        }
        Ok(())
    }

    fn on_insert(&mut self, key: &str, reservation: &Reservation) {
        self.retained += 1;
        if reservation.phase == ReservationPhase::Terminal {
            let at = reservation.terminal_at_ms.unwrap_or(u64::MAX);
            *self.terminal_buckets.entry(at).or_default() += 1;
        } else {
            self.non_terminal.insert(key.to_owned());
        }
    }

    /// A row left the table. Prune only removes terminal rows.
    fn on_remove_terminal(&mut self, terminal_at_ms: u64) {
        self.retained = self.retained.saturating_sub(1);
        if let Some(bucket) = self.terminal_buckets.get_mut(&terminal_at_ms) {
            *bucket -= 1;
            if *bucket == 0 {
                self.terminal_buckets.remove(&terminal_at_ms);
            }
        }
    }

    /// A non-terminal row became Terminal.
    fn on_terminal(&mut self, key: &str, terminal_at_ms: u64) {
        self.non_terminal.remove(key);
        *self.terminal_buckets.entry(terminal_at_ms).or_default() += 1;
    }

    fn earliest_due(&self, now_ms: u64) -> bool {
        self.terminal_buckets
            .first_key_value()
            .is_some_and(|(&at, _)| {
                now_ms.saturating_sub(at) >= crate::contract::REQUEST_RETENTION_MS
            })
    }

    fn coherent(&self) -> bool {
        let terminal: usize = self.terminal_buckets.values().sum();
        self.retained == self.non_terminal.len() + terminal
    }
}

/// Derive the ledger key from the caller, target and request identifiers.
pub fn request_key(caller_id: &str, target_id: &str, request_id: &str) -> String {
    let mut data = Vec::new();
    for field in [caller_id, target_id, request_id] {
        data.extend_from_slice(&(field.len() as u64).to_le_bytes());
        data.extend_from_slice(field.as_bytes());
    }
    blake3::hash(&data).to_hex().to_string()
}

fn expired(entry: &Reservation, now_ms: u64, retention: u64) -> bool {
    entry.phase == ReservationPhase::Terminal
        && entry
            .terminal_at_ms
            .is_some_and(|at| now_ms.saturating_sub(at) >= retention)
}

fn collect_non_terminal(
    gate: &LedgerGate,
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<(Vec<(String, Reservation)>, bool), LedgerError> {
    let mut entries = Vec::with_capacity(gate.non_terminal.len());
    let mut missed = false;
    for key in &gate.non_terminal {
        let Some(value) = table.get(key.as_str()).map_err(storage)? else {
            missed = true;
            continue;
        };
        entries.push((
            key.clone(),
            serde_json::from_slice(value.value()).map_err(storage)?,
        ));
    }
    Ok((entries, missed))
}

impl RequestLedger {
    /// Durable reservations used to reconcile terminal helper state after an
    /// API restart. Entries are never inferred from a client-supplied job ID.
    pub fn entries(&self) -> Result<Vec<(String, Reservation)>, LedgerError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(REQUESTS).map_err(storage)?;
        table
            .iter()
            .map_err(storage)?
            .map(|entry| {
                let (key, value) = entry.map_err(storage)?;
                Ok((
                    key.value().to_owned(),
                    serde_json::from_slice(value.value()).map_err(storage)?,
                ))
            })
            .collect()
    }
    /// Open or initialize the ledger and rebuild its capacity counters.
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        let directory = path
            .parent()
            .ok_or_else(|| storage("ledger has no parent"))?;
        fs::create_dir_all(directory).map_err(storage)?;
        let existed = path.exists();
        if !existed {
            let mut options = OpenOptions::new();
            options.create_new(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(path).map_err(storage)?;
        }
        let database = redb::Database::create(path).map_err(storage)?;
        let write = database.begin_write().map_err(storage)?;
        write.open_table(REQUESTS).map_err(storage)?;
        write.commit().map_err(storage)?;
        let mut gate = LedgerGate::default();
        let read = database.begin_read().map_err(storage)?;
        let table = read.open_table(REQUESTS).map_err(storage)?;
        gate.rebuild(&table)?;
        Ok(Self {
            database,
            gate: Mutex::new(gate),
        })
    }

    /// Read the current reservation for an exact ledger key.
    pub fn lookup(&self, key: &str) -> Result<Option<Reservation>, LedgerError> {
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(REQUESTS).map_err(storage)?;
        let bytes = table
            .get(key)
            .map_err(storage)?
            .map(|value| value.value().to_vec());
        bytes
            .map(|bytes| serde_json::from_slice(&bytes).map_err(storage))
            .transpose()
    }

    /// Active reservations (non-terminal), one point lookup per key. The
    /// periodic reconcile reads only these, so finished history is never
    /// scanned or re-parsed on the hot path.
    pub fn non_terminal_entries(&self) -> Result<Vec<(String, Reservation)>, LedgerError> {
        let mut gate = self.lock_gate();
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(REQUESTS).map_err(storage)?;
        let (entries, missed) = collect_non_terminal(&gate, &table)?;
        if !missed {
            return Ok(entries);
        }
        // A gate key has no row: only possible through writes outside this
        // type. Rebuild the mirror and retry so the caller sees the real set.
        gate.rebuild(&table)?;
        let (entries, _) = collect_non_terminal(&gate, &table)?;
        Ok(entries)
    }

    fn lock_gate(&self) -> std::sync::MutexGuard<'_, LedgerGate> {
        crate::unpoisoned(self.gate.lock())
    }

    /// Atomic first reservation. Same digest returns the existing job; a
    /// different digest is a conflict even when the first job is terminal.
    pub fn reserve_with_output(
        &self,
        key: &str,
        digest: [u8; 32],
        new_job_id: &str,
        now_ms: u64,
        output_limit_bytes: u64,
    ) -> Result<Reservation, LedgerError> {
        let mut gate = self.lock_gate();
        self.prune_locked(now_ms, &mut gate)?;
        let mut write = self.database.begin_write().map_err(storage)?;
        write
            .set_durability(redb::Durability::Immediate)
            .map_err(storage)?;
        let mut table = write.open_table(REQUESTS).map_err(storage)?;
        if let Some(value) = table.get(key).map_err(storage)? {
            let old: Reservation = serde_json::from_slice(value.value()).map_err(storage)?;
            return if old.digest == digest {
                Ok(old)
            } else {
                Err(LedgerError::Conflict)
            };
        }
        if output_limit_bytes > crate::contract::MAX_OUTPUT_BYTES {
            return Err(LedgerError::OutputLimit {
                requested: output_limit_bytes,
                limit: crate::contract::MAX_OUTPUT_BYTES,
            });
        }
        // Capacity comes from the in-memory gate, not a scan: reserving stays
        // O(1) in the table size instead of serde-parsing every retained row.
        if gate.non_terminal.len() >= MAX_ACTIVE_JOBS {
            return Err(LedgerError::ActiveCapacity {
                active: gate.non_terminal.len(),
                limit: MAX_ACTIVE_JOBS,
            });
        }
        if gate.retained >= MAX_RETAINED_REQUESTS {
            return Err(LedgerError::RequestCapacity {
                retained: gate.retained,
                limit: MAX_RETAINED_REQUESTS,
            });
        }
        let reservation = Reservation {
            job_id: new_job_id.to_owned(),
            digest,
            phase: ReservationPhase::Preparing,
            accepted_at_ms: now_ms,
            terminal_at_ms: None,
            output_limit_bytes,
            admission_error: None,
        };
        let bytes = serde_json::to_vec(&reservation).map_err(storage)?;
        table.insert(key, bytes.as_slice()).map_err(storage)?;
        drop(table);
        write.commit().map_err(storage)?;
        gate.on_insert(key, &reservation);
        Ok(reservation)
    }

    /// Commit a valid phase change for the bound request.
    pub fn advance(
        &self,
        key: &str,
        next: ReservationPhase,
        now_ms: u64,
    ) -> Result<Reservation, LedgerError> {
        let mut gate = self.lock_gate();
        let mut write = self.database.begin_write().map_err(storage)?;
        write
            .set_durability(redb::Durability::Immediate)
            .map_err(storage)?;
        let mut table = write.open_table(REQUESTS).map_err(storage)?;
        let bytes = table
            .get(key)
            .map_err(storage)?
            .ok_or(LedgerError::Missing)?
            .value()
            .to_vec();
        let mut entry: Reservation = serde_json::from_slice(&bytes).map_err(storage)?;
        let legal = matches!(
            (entry.phase, next),
            (ReservationPhase::Preparing, ReservationPhase::Accepted)
                | (ReservationPhase::Accepted, ReservationPhase::Terminal)
        );
        if !legal {
            return Err(LedgerError::InvalidTransition);
        }
        entry.phase = next;
        if next == ReservationPhase::Terminal {
            entry.terminal_at_ms = Some(now_ms);
        }
        let bytes = serde_json::to_vec(&entry).map_err(storage)?;
        table.insert(key, bytes.as_slice()).map_err(storage)?;
        drop(table);
        write.commit().map_err(storage)?;
        if next == ReservationPhase::Terminal {
            gate.on_terminal(key, now_ms);
        }
        Ok(entry)
    }

    /// Record that a request failed before its launch boundary. Only a
    /// Preparing reservation qualifies, and it owns no output. The request ID
    /// stays reserved: retries return this exact error and never launch.
    pub fn fail_preparing(
        &self,
        key: &str,
        error: crate::contract::ExecErrorV1,
        now_ms: u64,
    ) -> Result<Reservation, LedgerError> {
        self.tombstone(key, ReservationPhase::Preparing, error, now_ms)
    }

    /// Record that an accepted launch never produced a job. The caller must
    /// have proved that no launch is still in flight and that the lifetime
    /// owner has no record of the job.
    pub fn abandon_accepted(
        &self,
        key: &str,
        error: crate::contract::ExecErrorV1,
        now_ms: u64,
    ) -> Result<Reservation, LedgerError> {
        self.tombstone(key, ReservationPhase::Accepted, error, now_ms)
    }

    fn tombstone(
        &self,
        key: &str,
        expected: ReservationPhase,
        error: crate::contract::ExecErrorV1,
        now_ms: u64,
    ) -> Result<Reservation, LedgerError> {
        let mut gate = self.lock_gate();
        let mut write = self.database.begin_write().map_err(storage)?;
        write
            .set_durability(redb::Durability::Immediate)
            .map_err(storage)?;
        let mut table = write.open_table(REQUESTS).map_err(storage)?;
        let bytes = table
            .get(key)
            .map_err(storage)?
            .ok_or(LedgerError::Missing)?
            .value()
            .to_vec();
        let mut entry: Reservation = serde_json::from_slice(&bytes).map_err(storage)?;
        if entry.phase != expected {
            return Err(LedgerError::InvalidTransition);
        }
        entry.phase = ReservationPhase::Terminal;
        entry.terminal_at_ms = Some(now_ms);
        entry.output_limit_bytes = 0;
        entry.admission_error = Some(error);
        let bytes = serde_json::to_vec(&entry).map_err(storage)?;
        table.insert(key, bytes.as_slice()).map_err(storage)?;
        drop(table);
        write.commit().map_err(storage)?;
        gate.on_terminal(key, now_ms);
        Ok(entry)
    }

    /// Prune only terminal tombstones after the full request retention window.
    /// Preparing and accepted records cannot expire while execution is uncertain.
    /// When nothing is due this opens no transaction at all, so the periodic
    /// reconcile no longer writes and fsyncs the ledger every pass.
    pub fn prune(&self, now_ms: u64) -> Result<usize, LedgerError> {
        let mut gate = self.lock_gate();
        self.prune_locked(now_ms, &mut gate)
    }

    fn prune_locked(&self, now_ms: u64, gate: &mut LedgerGate) -> Result<usize, LedgerError> {
        if !gate.earliest_due(now_ms) {
            return Ok(0);
        }
        let read = self.database.begin_read().map_err(storage)?;
        let table = read.open_table(REQUESTS).map_err(storage)?;
        let mut expired_keys: Vec<(String, u64)> = Vec::new();
        for entry in table.iter().map_err(storage)? {
            let (key, value) = entry.map_err(storage)?;
            let reservation: Reservation =
                serde_json::from_slice(value.value()).map_err(storage)?;
            if expired(&reservation, now_ms, crate::contract::REQUEST_RETENTION_MS) {
                expired_keys.push((
                    key.value().to_owned(),
                    reservation.terminal_at_ms.unwrap_or(u64::MAX),
                ));
            }
        }
        if expired_keys.is_empty() {
            // The gate promised rows this table does not have, which only
            // happens through writes outside this type. Recompute the mirror
            // instead of mutating the table.
            gate.rebuild(&table)?;
            return Ok(0);
        }
        drop(table);
        drop(read);
        let mut write = self.database.begin_write().map_err(storage)?;
        // Pruning is idempotent and repeats after any crash, so the removals
        // ride along with the next Immediate commit instead of fsyncing now.
        write
            .set_durability(redb::Durability::None)
            .map_err(storage)?;
        {
            let mut table = write.open_table(REQUESTS).map_err(storage)?;
            for (key, _) in &expired_keys {
                table.remove(key.as_str()).map_err(storage)?;
            }
        }
        write.commit().map_err(storage)?;
        for (_, at) in &expired_keys {
            gate.on_remove_terminal(*at);
        }
        if !gate.coherent() {
            let read = self.database.begin_read().map_err(storage)?;
            let table = read.open_table(REQUESTS).map_err(storage)?;
            gate.rebuild(&table)?;
        }
        Ok(expired_keys.len())
    }
}
