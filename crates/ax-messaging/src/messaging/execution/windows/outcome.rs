//! Durable terminal audit outcomes shared by both Windows supervision paths.
//!
//! A terminal status — including a synthesised `Lost` — is published once into
//! the job directory as the same `exec.outcome.v1` record the Unix supervisors
//! write. Both compositions therefore carry identical evidence: the Exec v1
//! RPC service's jobs below `<state>/exec/jobs` and the messaging scheduler's
//! local-exec jobs below `<state>/local-exec/jobs`.
//!
//! The record stays after durable admission so it remains the evidence trail;
//! a separate acknowledgement marker records that admission. A crash between
//! admitting the event and writing the marker is a safe duplicate, and every
//! operation here is idempotent and tolerant of a concurrent publisher.

use aster_exec::contract::{ExecErrorCodeV1, ExecErrorV1};
use aster_exec_client::JobStatusV1;
use std::path::Path;

/// The durable terminal outcome record.
pub(super) const OUTCOME_FILE: &str = "audit-outcome.json";
/// Written only after the audit sink durably admitted the outcome.
pub(super) const OUTCOME_ACK_FILE: &str = "audit-outcome.acked";
const OUTCOME_LIMIT_BYTES: usize = 65536;

/// The terminal audit event for one job.
///
/// This is the record `aster_exec::unix_supervisor::terminal_outcome`
/// produces on Unix; the field set and serialization must stay identical so
/// one collector reads every host.
pub(super) fn terminal_outcome(status: &JobStatusV1) -> Result<Vec<u8>, ExecErrorV1> {
    let event = serde_json::json!({
        "timestamp_ms": status.finished_at_ms.unwrap_or_else(aster_exec::unix_millis),
        "kind": "exec.outcome.v1",
        "payload": {
            "version": 1,
            "job_id": status.job.job_id,
            "target_id": status.job.target_id,
            "state": status.state,
            "reason_code": status.reason_code,
            "finished_at_ms": status.finished_at_ms,
            "exit_code": status.exit_code,
            "signal": status.signal,
        }
    });
    serde_json::to_vec(&event).map_err(|error| ExecErrorV1 {
        code: ExecErrorCodeV1::BackendFailure,
        safe_message: format!("Windows Exec terminal outcome cannot be encoded: {error}"),
        request_id: None,
        job_id: Some(status.job.job_id.clone()),
        retryable: true,
        retry_after_ms: None,
    })
}

fn error(directory: &Path, message: String) -> ExecErrorV1 {
    ExecErrorV1 {
        code: ExecErrorCodeV1::SupervisorUnavailable,
        safe_message: message,
        request_id: None,
        job_id: directory
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        retryable: true,
        retry_after_ms: None,
    }
}

/// Write the outcome record through a private temporary file.
///
/// `std::fs::rename` replaces an existing destination on Windows, so a lost
/// race with a concurrent publisher is not detected here: the other
/// publisher's record is simply the one that remains, and the temporary file
/// is removed on every outcome. Both records describe the same terminal job
/// status; a synthesized `Lost` race can differ only in its observation
/// timestamp, which is equivalent evidence.
fn publish_bytes(directory: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temporary = directory.join(format!(".audit-{}", uuid::Uuid::new_v4().simple()));
    if let Err(error) = super::write_private_new(&temporary, bytes) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    let path = directory.join(OUTCOME_FILE);
    match std::fs::rename(&temporary, &path) {
        Ok(()) => Ok(()),
        Err(_) if path.exists() => {
            let _ = std::fs::remove_file(&temporary);
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

/// Publish the outcome for one terminal status unless a record already
/// exists.
///
/// This is publish-if-missing intent, not an atomic guarantee: the existence
/// check races a concurrent observer and a rename can replace the other
/// publisher's record (see [`publish_bytes`]). The records are equivalent, so
/// either is acceptable. An existing record is never replaced deliberately:
/// it is the durable evidence, even when unreadable and preserved for repair.
pub(super) fn publish(directory: &Path, status: &JobStatusV1) -> Result<(), ExecErrorV1> {
    if std::fs::symlink_metadata(directory.join(OUTCOME_FILE)).is_ok() {
        return Ok(());
    }
    let bytes = terminal_outcome(status)?;
    publish_bytes(directory, &bytes).map_err(|failure| {
        error(
            directory,
            format!("Windows Exec audit outcome cannot be recorded: {failure}"),
        )
    })
}

/// The outcome bytes still owed to the audit sink for one terminal job, or
/// `None` when it was already acknowledged. A corrupt retained record is
/// returned as stored: the Exec service logs it and preserves it for repair
/// instead of this runtime overwriting evidence.
pub(super) fn retained(
    directory: &Path,
    status: &JobStatusV1,
) -> Result<Option<Vec<u8>>, ExecErrorV1> {
    if std::fs::symlink_metadata(directory.join(OUTCOME_ACK_FILE)).is_ok() {
        return Ok(None);
    }
    publish(directory, status)?;
    let bytes =
        crate::files::read_bounded(&directory.join(OUTCOME_FILE), OUTCOME_LIMIT_BYTES, true)
            .map_err(|failure| {
                error(
                    directory,
                    format!("Windows Exec audit outcome is unreadable: {failure}"),
                )
            })?;
    Ok(Some(bytes))
}

/// Record durable admission of the outcome. Idempotent: re-acknowledging
/// after a crash between admission and this call is a no-op.
pub(super) fn acknowledge(directory: &Path) -> Result<(), ExecErrorV1> {
    let marker = directory.join(OUTCOME_ACK_FILE);
    if std::fs::symlink_metadata(&marker).is_ok() {
        return Ok(());
    }
    match super::write_private_new(&marker, b"acked\n") {
        Ok(()) => Ok(()),
        // A concurrent acknowledgement created the marker first.
        Err(_) if std::fs::symlink_metadata(&marker).is_ok() => Ok(()),
        Err(failure) => Err(error(
            directory,
            format!("Windows Exec audit acknowledgement cannot be recorded: {failure}"),
        )),
    }
}
