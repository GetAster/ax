//! Shared Unix control, output and audit behavior; native lifecycle ownership stays local.
use crate::contract::{
    CancelReceiptV1, DEFAULT_CANCEL_GRACE_MS, ExecErrorCodeV1, ExecErrorV1, JobStatusV1,
    MAX_CANCEL_GRACE_MS, OutputStreamV1,
};
use crate::executable::{Extensions, Search};
use crate::local_control::{ControlRequestV1, ControlResponseV1};
use crate::spool::{AppendResult, Spool};
use crate::state::JobStore;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};

/// Resolve a planned executable against the PATH carried by the launch plan.
///
/// The supervisor is started by the platform manager (systemd user manager or
/// launchd), so its own PATH cannot be assumed to contain the owner's local
/// install directories. A bare name is resolved against the plan's PATH
/// override, falling back to the supervisor's `default_path` (the
/// [`crate::executable::default_payload_path`] it gives the payload); an absolute or
/// path-bearing executable is used unchanged. Absence is a launch error the
/// caller reports as `launch_error`, never a fallback to another executable.
pub(crate) fn resolve_executable(
    executable: &str,
    environment: &BTreeMap<String, String>,
    default_path: &str,
) -> io::Result<PathBuf> {
    let planned = Path::new(executable);
    if planned.is_absolute() || planned.components().count() > 1 {
        return Ok(planned.to_owned());
    }
    let search = environment
        .get("PATH")
        .map(String::as_str)
        .unwrap_or(default_path);
    crate::executable::find_in_path(
        planned.as_os_str(),
        &Search {
            path: std::ffi::OsStr::new(&search),
            extensions: Extensions::None,
            recover_case: false,
        },
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{executable} was not found in the execution PATH"),
        )
    })
}

/// What a payload needs to start Windows executables under WSL.
///
/// A supervisor started by the systemd user manager runs outside every WSL
/// session, so its payload has no `WSL_INTEROP`. WSL then uses the systemd
/// init's interop socket (`/run/WSL/1_interop`), which starts a Windows
/// executable only from a Windows-drive working directory; from a Linux path
/// it fails with "Invalid argument". A session's `Relay(...)` socket works from
/// any working directory.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct WslInterop {
    /// The newest live session relay socket. `None` leaves WSL's own default.
    pub socket: Option<PathBuf>,
    /// Windows system tool directories, in the order Windows lists them.
    pub windows_path: Vec<PathBuf>,
}

/// [`WslInterop`] for this machine, or `None` outside WSL.
#[cfg(target_os = "linux")]
pub(crate) fn wsl_interop() -> Option<WslInterop> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    if !release.to_ascii_lowercase().contains("microsoft") {
        return None;
    }
    Some(wsl_interop_in(
        Path::new("/run/WSL"),
        Path::new("/proc"),
        Path::new("/mnt/c/Windows"),
    ))
}

/// Select the interop socket and Windows directories from a WSL layout.
///
/// A candidate is a socket named `<pid>_interop` (the `1_interop` symlink is
/// skipped) whose process is still a session relay. A relay whose Windows
/// side has stopped answering cannot be told apart from the layout; the
/// newest live session is chosen.
#[cfg(target_os = "linux")]
pub(crate) fn wsl_interop_in(run_wsl: &Path, proc_root: &Path, windows: &Path) -> WslInterop {
    use std::os::unix::fs::FileTypeExt;
    let mut newest: Option<(std::time::SystemTime, u32, PathBuf)> = None;
    for entry in std::fs::read_dir(run_wsl).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|name| name.strip_suffix("_interop"))
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !metadata.file_type().is_socket() {
            continue;
        }
        let relay = std::fs::read_to_string(proc_root.join(pid.to_string()).join("comm"))
            .is_ok_and(|comm| comm.starts_with("Relay("));
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if relay
            && newest
                .as_ref()
                .is_none_or(|(time, known, _)| (modified, pid) > (*time, *known))
        {
            newest = Some((modified, pid, entry.path()));
        }
    }
    let windows_path = [
        windows.join("System32"),
        windows.to_owned(),
        windows.join("System32").join("Wbem"),
        windows
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0"),
        windows.join("System32").join("OpenSSH"),
    ]
    .into_iter()
    .filter(|directory| directory.is_dir())
    .collect();
    WslInterop {
        socket: newest.map(|(_, _, path)| path),
        windows_path,
    }
}

/// The durable audit outcome for a terminal job. The helper uses the same
/// record when it settles a job whose supervisor was lost.
pub(crate) fn terminal_outcome(status: &JobStatusV1) -> io::Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "timestamp_ms": status.finished_at_ms.unwrap_or_else(crate::unix_millis),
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
    }))
    .map_err(io::Error::other)
}

pub(crate) fn account_environment(
    uid: u32,
) -> io::Result<(std::ffi::OsString, std::ffi::OsString, std::ffi::OsString)> {
    use std::{ffi::CStr, os::unix::ffi::OsStringExt};
    // SAFETY: zeroing a POD passwd struct is sound, and getpwuid_r fully
    // overwrites the fields it reports before the null checks read them.
    let mut record: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0u8; 65536];
    // SAFETY: the record, buffer and result out-parameters are valid for
    // the call; the buffer stays alive until the returned pointers are
    // consumed, and result is checked for null before any field is read.
    let code = unsafe {
        libc::getpwuid_r(
            uid,
            &mut record,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    if result.is_null()
        || record.pw_name.is_null()
        || record.pw_dir.is_null()
        || record.pw_shell.is_null()
    {
        return Err(io::Error::other("payload account is unavailable"));
    }
    // SAFETY: the pointer passed to this closure was checked non-null above
    // and belongs to the passwd record, whose buffer stays alive for the
    // whole scope; getpwuid_r NUL-terminates every string it reports.
    let text =
        |ptr| std::ffi::OsString::from_vec(unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec());
    let home = text(record.pw_dir);
    if !std::path::Path::new(&home).is_absolute() {
        return Err(io::Error::other("payload home is not absolute"));
    }
    Ok((text(record.pw_name), home, text(record.pw_shell)))
}

/// Native wrappers authenticate their peer before dispatch. Only native payload
/// completion and cancellation actions differ between the Unix backends. The
/// cancellation callback preserves an existing stop reason and escalation deadline.
pub(crate) fn dispatch(
    request: ControlRequestV1,
    store: &JobStore,
    spool: &mut Spool,
    completed: impl FnOnce() -> io::Result<bool>,
    cancel: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<ControlResponseV1> {
    Ok(match request {
        ControlRequestV1::Status => {
            ControlResponseV1::Status(Box::new(store.state().status.clone()))
        }
        ControlRequestV1::Output { cursor, max_bytes } => {
            match spool.page(cursor, max_bytes, store.state().status.state.is_terminal()) {
                Ok(page) => ControlResponseV1::Output(page),
                Err(error) => ControlResponseV1::Error(ExecErrorV1 {
                    code: if error.kind() == io::ErrorKind::InvalidInput {
                        ExecErrorCodeV1::InvalidArgument
                    } else {
                        ExecErrorCodeV1::BackendFailure
                    },
                    safe_message: if error.kind() == io::ErrorKind::InvalidInput {
                        "invalid output request"
                    } else {
                        "retained output is unavailable"
                    }
                    .into(),
                    request_id: None,
                    job_id: None,
                    retryable: false,
                    retry_after_ms: None,
                }),
            }
        }
        ControlRequestV1::Cancel { grace_ms } => {
            let grace = grace_ms.unwrap_or(DEFAULT_CANCEL_GRACE_MS);
            if grace > MAX_CANCEL_GRACE_MS {
                ControlResponseV1::Error(ExecErrorV1::invalid("cancel grace exceeds limit"))
            } else {
                let already_terminal = store.state().status.state.is_terminal() || completed()?;
                if !already_terminal {
                    cancel(grace)?;
                }
                ControlResponseV1::Cancel(CancelReceiptV1 {
                    job: store.state().status.job.clone(),
                    accepted_at_ms: crate::unix_millis(),
                    already_terminal,
                })
            }
        }
    })
}

pub(crate) enum PipeEvent {
    Data(OutputStreamV1, Vec<u8>),
    ReadError(io::Error),
}

/// A read error is observable by the supervisor, rather than indistinguishable
/// from clean EOF. The bounded channel retains output backpressure.
pub(crate) fn read_pipe(
    mut pipe: impl Read,
    stream: OutputStreamV1,
    sender: SyncSender<PipeEvent>,
    wake: impl Fn(),
) {
    let mut buffer = [0; crate::spool::MAX_FRAME_BYTES];
    loop {
        let event = match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => PipeEvent::Data(stream, buffer[..size].to_vec()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => PipeEvent::ReadError(error),
        };
        let failed = matches!(event, PipeEvent::ReadError(_));
        if sender.send(event).is_err() {
            break;
        }
        wake();
        if failed {
            break;
        }
    }
    drop(sender);
    wake();
}

fn drain_batch(
    receiver: &Receiver<PipeEvent>,
    mut append: impl FnMut(OutputStreamV1, &[u8]) -> io::Result<AppendResult>,
    mut sync: impl FnMut() -> io::Result<()>,
    mut publish: impl FnMut(u64, bool) -> io::Result<()>,
) -> io::Result<bool> {
    let mut advance: Option<AppendResult> = None;
    let result = (|| {
        for _ in 0..64 {
            match receiver.try_recv() {
                Ok(PipeEvent::Data(stream, bytes)) => {
                    let appended = append(stream, &bytes)?;
                    advance = Some(AppendResult {
                        next_sequence: appended.next_sequence,
                        truncated: appended.truncated || advance.is_some_and(|a| a.truncated),
                    });
                }
                Ok(PipeEvent::ReadError(error)) => return Err(error),
                Err(TryRecvError::Empty) => return Ok(false),
                Err(TryRecvError::Disconnected) => return Ok(true),
            }
        }
        Ok(false)
    })();
    // Publish only completed appends, including those preceding a later failure.
    // The drain flushes once per batch and only then advances the durable
    // cursor: a crash before that metadata commit leaves an unpublished tail
    // for recovery, and one batch costs one flush instead of one per pipe read.
    if let Some(advance) = advance {
        sync()?;
        publish(advance.next_sequence, advance.truncated)?;
    }
    result
}

pub(crate) fn drain_output(
    receiver: &Receiver<PipeEvent>,
    spool: &mut Spool,
    store: &mut JobStore,
) -> io::Result<bool> {
    let spool = std::cell::RefCell::new(spool);
    let result = drain_batch(
        receiver,
        |stream, bytes| spool.borrow_mut().append(stream, bytes),
        || spool.borrow_mut().sync(),
        |cursor, truncated| {
            store
                .advance_output(cursor, truncated)
                .map_err(io::Error::other)
        },
    );
    if let Err(error) = &result {
        eprintln!(
            "job {} output collection failed: {error}",
            store.state().status.job.job_id
        );
    }
    result
}
