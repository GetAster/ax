//! The detached Windows job supervisor.
//!
//! One process supervises one payload. It owns the kill-on-close Job Object,
//! captures stdout/stderr into the job's output log and answers cancellation
//! and execution-deadline requests by terminating that Job Object. It writes a
//! terminal status before exiting; a crash instead closes the job handle, which
//! terminates the payload, and the backend reports the retained job `Lost`.
//!
//! Process start is not an outcome: the supervisor reports `Running` only after
//! the payload exists, and only the payload's own exit (or the supervisor's
//! termination primitive) produces a terminal state. Output silence is never
//! interpreted.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aster_diagnostics::{Error, ErrorKind, Result};
use aster_exec_client::{JobStateV1, JobStatusV1, OutputStreamV1};

use super::{
    CANCEL_FILE, JOB_LAYOUT_VERSION, MAX_FRAME_BYTES, MAX_SPEC_BYTES, OUTPUT_FILE, STATUS_FILE,
    StatusFile, SupervisorIdentity, SupervisorSpec, guarantees_for, now_ms, write_private_new,
};
use crate::platform::windows;

/// `CREATE_NO_WINDOW`: the payload must never flash or attach to a console.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STATUS_INTERVAL: Duration = Duration::from_millis(200);
const CONTROL_INTERVAL: Duration = Duration::from_millis(100);
/// After termination, a descendant that escaped the job could still hold a
/// pipe open. Output collection waits this long, then closes the sink.
const READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// The hidden `internal windows-supervisor --spec FILE` entry point.
pub fn run(spec_path: std::path::PathBuf) -> Result<()> {
    let directory = spec_path
        .parent()
        .ok_or_else(|| Error::usage("Windows Exec supervisor specification has no directory"))?
        .to_path_buf();
    // The job specification carries message-derived instruction bytes and the
    // caller identity, so it is read through the private-state policy.
    let file = windows::open_private_read(&spec_path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SPEC_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SPEC_BYTES {
        return Err(Error::usage(
            "Windows Exec supervisor specification exceeds its bound",
        ));
    }
    let spec: SupervisorSpec = serde_json::from_slice(&bytes)?;
    if spec.version != JOB_LAYOUT_VERSION {
        return Err(Error::new(
            ErrorKind::Failure,
            format!(
                "unsupported Windows Exec job layout version {}; a migration is required",
                spec.version
            ),
        ));
    }
    supervise(&spec, &directory).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("Windows Exec supervisor failed: {error}"),
        )
    })
}

fn supervise(spec: &SupervisorSpec, directory: &Path) -> std::io::Result<()> {
    let identity = SupervisorIdentity {
        version: JOB_LAYOUT_VERSION,
        pid: std::process::id(),
        started_at_ms: windows::current_process_creation_time_ms().unwrap_or(0),
    };
    let output = open_output(directory)?;
    let sink = Arc::new(Mutex::new(OutputSink::new(output, spec.output_limit())?));
    let job = match windows::create_kill_on_close_job() {
        Ok(job) => Arc::new(job),
        Err(error) => {
            write_launch_failure(
                spec,
                directory,
                &identity,
                &sink,
                "supervision_unavailable",
                &format!("cannot create the Windows job object: {error}"),
            )?;
            return Ok(());
        }
    };
    // Capture the account's registry environment once for this supervision.
    // Neither executable resolution nor the payload may use the supervisor's
    // inherited process environment.
    let environment = windows::payload_environment_from_registry();
    let mut child = match spawn_payload(&spec.request, &environment) {
        Ok(child) => child,
        Err(failure) => {
            write_launch_failure(
                spec,
                directory,
                &identity,
                &sink,
                failure.reason,
                &failure.message,
            )?;
            return Ok(());
        }
    };
    {
        use std::os::windows::io::AsRawHandle;
        if let Err(error) = windows::assign_process_to_job(&job, child.as_raw_handle()) {
            // Running the payload outside the job would defeat cancellation,
            // the execution deadline and crash containment. Stop it instead.
            let _ = child.kill();
            let _ = child.wait();
            write_launch_failure(
                spec,
                directory,
                &identity,
                &sink,
                "supervision_unavailable",
                &format!("cannot place the payload in the Windows job object: {error}"),
            )?;
            return Ok(());
        }
    }
    let started_at_ms = now_ms();
    let mut running = base_status(spec, JobStateV1::Running);
    running.started_at_ms = Some(started_at_ms);
    write_status(
        directory,
        &StatusFile {
            version: JOB_LAYOUT_VERSION,
            job: running.clone(),
            output_truncated: false,
            supervisor: identity.clone(),
        },
    )?;

    let stop = Arc::new(AtomicBool::new(false));
    let flags = Arc::new(ControlFlags::default());
    let writer = status_writer(
        directory.to_path_buf(),
        running.clone(),
        sink.clone(),
        identity.clone(),
        stop.clone(),
    );
    let control = control_loop(
        directory.to_path_buf(),
        job.clone(),
        spec.request.execution_timeout_ms,
        flags.clone(),
        stop.clone(),
    );
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(read_stream(stdout, OutputStreamV1::Stdout, sink.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(read_stream(stderr, OutputStreamV1::Stderr, sink.clone()));
    }
    if let Some(stdin) = child.stdin.take() {
        let input = spec.request.stdin_bytes.clone().unwrap_or_default();
        // A payload that never reads stdin must not block supervision; the
        // pipe closes when the child exits.
        std::thread::spawn(move || {
            let mut stdin = stdin;
            let _ = stdin.write_all(&input);
        });
    }

    let exit = child.wait()?;
    let finished_at_ms = now_ms();
    // The payload is gone; terminate any descendant it left behind. This also
    // releases the output pipes held by those descendants.
    let _ = windows::terminate_job(&job, 1);
    stop.store(true, Ordering::SeqCst);
    let writer_panicked = writer.join().is_err();
    let control_panicked = control.join().is_err();
    let drain_deadline = Instant::now() + READER_DRAIN_TIMEOUT;
    while readers.iter().any(|reader| !reader.is_finished()) && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (cursor, truncated) = {
        let mut sink = sink_guard(&sink);
        sink.closed = true;
        // Publish only output that is durable: one flush for the terminal
        // cursor instead of one per pipe read.
        sink.sync()?;
        sink.cursor()
    };
    let mut terminal = running;
    terminal.finished_at_ms = Some(finished_at_ms);
    terminal.output_cursor = cursor;
    terminal.exit_code = None;
    terminal.signal = None;
    terminal.reason_code = None;
    // A termination primitive and the payload's own exit can race. When the
    // payload exited successfully, the observed success wins: a deadline or
    // cancellation that arrived at the same instant did not decide the
    // outcome. A nonzero exit under the same race is reported as the
    // cancellation or deadline that was in force, because the supervisor
    // cannot tell the payload's own failure from that termination.
    if flags.cancelled.load(Ordering::SeqCst) && !exit.success() {
        terminal.state = JobStateV1::Cancelled;
        terminal.reason_code = Some("cancelled".into());
    } else if flags.timed_out.load(Ordering::SeqCst) && !exit.success() {
        terminal.state = JobStateV1::TimedOut;
        terminal.reason_code = Some("execution_timeout".into());
    } else if exit.success() {
        terminal.state = JobStateV1::Succeeded;
    } else {
        terminal.state = JobStateV1::Failed;
        terminal.exit_code = exit.code();
    }
    write_status(
        directory,
        &StatusFile {
            version: JOB_LAYOUT_VERSION,
            job: terminal,
            output_truncated: truncated,
            supervisor: identity,
        },
    )?;
    match (writer_panicked, control_panicked) {
        (true, true) => return Err(std::io::Error::other("status and control workers panicked")),
        (true, false) => return Err(std::io::Error::other("status worker panicked")),
        (false, true) => return Err(std::io::Error::other("control worker panicked")),
        (false, false) => {}
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct SpawnFailure {
    reason: &'static str,
    message: String,
}

/// Resolve a planned executable against the payload environment captured for
/// this supervision.
///
/// A request may carry explicit `PATH`/`PATHEXT` overrides: the plan values
/// are authoritative when present. A request from the Exec client usually
/// carries neither, so a bare name falls back to the account's registry
/// environment captured once when the supervisor starts. The supervisor's own
/// process PATH is never consulted: an inherited daemon environment is not the
/// owner's shell environment.
///
/// A bare name is resolved only through `PATHEXT`, matching cmd.exe: an
/// extensionless file beside the real command (npm's POSIX shell shim, which
/// `CreateProcessW` cannot start) is never the resolution. A name that already
/// carries an extension is used as given. A path-bearing relative name is
/// anchored to the request's working directory: `CreateProcessW` resolves a
/// partial application name against the parent's current directory, which is
/// the job directory here, not the request cwd. An absolute name is used
/// unchanged. Absence is a launch error.
pub(super) fn resolve_executable_with_environment(
    request: &aster_exec_client::ExecRequestV1,
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
) -> std::result::Result<std::path::PathBuf, SpawnFailure> {
    let executable = Path::new(&request.executable);
    if executable.has_root() {
        // Absolute names and rooted-but-drive-less names (`\tools\x.exe`) are
        // used unchanged. A rooted name is not relative to the request
        // directory; the platform resolves it against the drive the process is
        // on, and joining it would silently choose a different drive.
        return Ok(executable.to_owned());
    }
    if matches!(
        executable.components().next(),
        Some(std::path::Component::Prefix(_))
    ) {
        // A drive-relative name (`C:build.exe`) is resolved by Windows against
        // the current directory on that drive, not against the request cwd.
        // Joining it would drop the prefix and anchor it to this request's
        // directory, changing the platform's documented meaning.
        return Ok(executable.to_owned());
    }
    if executable.components().count() > 1 {
        // The working directory reaches the child only as `lpCurrentDirectory`;
        // it does not participate in the application-name lookup. Anchor the
        // name now so a path-bearing relative executable means the request's
        // directory, as it does on Unix after chdir.
        return Ok(Path::new(&request.cwd).join(executable));
    }
    let missing = || SpawnFailure {
        reason: missing_executable_reason(request),
        message: format!(
            "{} was not found in the execution PATH",
            bounded_executable(&request.executable)
        ),
    };
    let path = request
        .environment_overrides
        .get("PATH")
        .map(|path| std::ffi::OsStr::new(path.as_str()))
        .or_else(|| environment_value(environment, "PATH"));
    let Some(path) = path else {
        return Err(missing());
    };
    let pathext = request
        .environment_overrides
        .get("PATHEXT")
        .map(|pathext| std::ffi::OsStr::new(pathext.as_str()))
        .or_else(|| environment_value(environment, "PATHEXT"));
    aster_exec::executable::find_in_path(
        executable.as_os_str(),
        &aster_exec::executable::Search {
            path,
            extensions: aster_exec::executable::Extensions::Windows(pathext),
            recover_case: true,
        },
    )
    .ok_or_else(missing)
}

/// One value from the captured payload environment, matched
/// case-insensitively because Windows environment names are.
fn environment_value<'a>(
    environment: &'a [(std::ffi::OsString, std::ffi::OsString)],
    name: &str,
) -> Option<&'a std::ffi::OsStr> {
    environment
        .iter()
        .find(|(key, _)| key.to_string_lossy().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_os_str())
}

/// Reason code for a failed planned-executable resolution. The working
/// directory is checked first so a bad cwd is not reported as a missing
/// executable.
fn missing_executable_reason(request: &aster_exec_client::ExecRequestV1) -> &'static str {
    let cwd = Path::new(&request.cwd);
    if !cwd.is_absolute() || !cwd.is_dir() {
        return "cwd_invalid";
    }
    "executable_not_found"
}

fn is_batch_executable(executable: &Path) -> bool {
    executable
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("cmd") || extension.eq_ignore_ascii_case("bat")
        })
}

/// The interpreter that can run a resolved script file, for the extensions
/// `CreateProcessW` cannot start.
///
/// `.cmd`/`.bat` are wrapped through cmd.exe above. `.ps1` is not in a stock
/// `PATHEXT` but owners add it, and a plan may declare it; the Windows Script
/// Host suffixes are stock `PATHEXT` entries. `CreateProcessW` executes only PE
/// images, so handing one of these to the spawn fails with an opaque "not a
/// valid Win32 application"; the supervisor refuses it first with the
/// interpreter to submit explicitly.
pub(super) fn script_interpreter(executable: &Path) -> Option<&'static str> {
    let extension = executable.extension()?.to_str()?.to_ascii_lowercase();
    match extension.as_str() {
        "ps1" => Some("powershell.exe -File"),
        "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" => Some("cscript.exe"),
        _ => None,
    }
}

/// Environment name that carries the batch script path past cmd's
/// percent-expansion pass.
///
/// A literal percent in a path cannot be escaped on a `cmd /C` command line:
/// `%%` collapses to `%` only inside a batch file, not in command-line
/// context, so doubling would corrupt the operand. A variable reference is
/// expanded exactly once and its value is not rescanned, so the resolved path
/// reaches cmd literally. Arguments keep their literal text: cmd still expands
/// `%NAME%` there, and that is inherent to running a batch file through the
/// command processor.
pub(super) const BATCH_SCRIPT_ENV: &str = "AX_EXEC_BATCH_SCRIPT";

/// Build the `/C` operand for a batch file.
///
/// `/S` strips the first and last quote of the command string, so the whole
/// command is wrapped in one extra pair: `""%AX_EXEC_BATCH_SCRIPT%" "arg""`.
/// Each element is quoted individually because cmd splits on whitespace and
/// treats its own metacharacters specially; a literal quote is doubled, which
/// is this code's convention inside a quoted argument (cmd has no general
/// escape for a quote inside a quoted token).
pub(super) fn batch_command_line(argv: &[String]) -> String {
    let mut line = String::from("\"");
    quote_batch_element(&mut line, &format!("%{BATCH_SCRIPT_ENV}%"));
    for argument in argv {
        line.push(' ');
        quote_batch_element(&mut line, argument);
    }
    line.push('"');
    line
}

fn quote_batch_element(line: &mut String, value: &str) {
    line.push('"');
    for character in value.chars() {
        if character == '"' {
            line.push('"');
        }
        line.push(character);
    }
    line.push('"');
}

fn spawn_payload(
    request: &aster_exec_client::ExecRequestV1,
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
) -> std::result::Result<std::process::Child, SpawnFailure> {
    use std::os::windows::process::CommandExt;
    let executable = resolve_executable_with_environment(request, environment)?;
    let batch = is_batch_executable(&executable);
    if batch {
        for argument in &request.argv {
            // Quoting cannot protect an argument from cmd's percent expansion,
            // and a line break would break the generated batch script, so a
            // batch target refuses them outright instead of running a
            // caller's text as cmd syntax.
            if let Some(metacharacter) =
                super::super::batch::refused_batch_argument_metacharacter(argument)
            {
                return Err(SpawnFailure {
                    reason: "unsupported_argument",
                    message: format!(
                        "cannot start {}: the batch argument {argument:?} contains {metacharacter:?}, \
                         which cannot be carried on a batch command line; submit the command \
                         through a different interpreter",
                        bounded_executable(&request.executable)
                    ),
                });
            }
        }
    }
    if batch && !executable.is_file() {
        // cmd.exe would accept a missing operand, fail while trying to open
        // the script, and turn a missing executable into an ordinary nonzero
        // exit. Keep the pre-launch classification a missing `.exe` gets.
        return Err(SpawnFailure {
            reason: missing_executable_reason(request),
            message: format!(
                "cannot start {}: the batch file does not exist",
                bounded_executable(&request.executable)
            ),
        });
    }
    if let Some(interpreter) = script_interpreter(&executable) {
        if !executable.is_file() {
            return Err(SpawnFailure {
                reason: missing_executable_reason(request),
                message: format!(
                    "cannot start {}: the script file does not exist",
                    bounded_executable(&request.executable)
                ),
            });
        }
        return Err(SpawnFailure {
            reason: "unsupported_executable",
            message: format!(
                "cannot start {}: {} is a script that Windows cannot start as a process; \
                 submit {interpreter} explicitly with the script path in argv, or install \
                 the native Windows executable for a messaging harness that resolves its \
                 bare name to this file",
                bounded_executable(&request.executable),
                bounded_executable(&executable.display().to_string())
            ),
        });
    }
    let mut command = if batch {
        // CreateProcessW rejects a batch file with ERROR_BAD_EXE_FORMAT; only
        // cmd.exe can run it. The fixed switch list is the batch policy's
        // `cmd_batch_invocation_prefix`: `/D` disables AutoRun commands,
        // `/V:OFF` disables delayed expansion so a registry default cannot
        // expand `!` inside the quoted arguments, and the documented `/S /C`
        // pair selects cmd's quoting and runs the command and exits.
        let comspec = request
            .environment_overrides
            .get("COMSPEC")
            .map(std::path::PathBuf::from)
            .or_else(|| environment_value(environment, "COMSPEC").map(std::path::PathBuf::from))
            .or_else(|| {
                // A Windows install need not be on C:, so derive the
                // interpreter from the captured SystemRoot before falling back
                // to the conventional location.
                environment_value(environment, "SystemRoot")
                    .map(|root| Path::new(root).join("System32").join("cmd.exe"))
            })
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let mut command = std::process::Command::new(comspec);
        command
            .args(super::super::batch::cmd_batch_invocation_prefix())
            .raw_arg(batch_command_line(&request.argv));
        command
    } else {
        let mut command = std::process::Command::new(&executable);
        command.args(&request.argv);
        command
    };
    // The payload receives the fixed account base, never the supervisor's
    // inherited block; plan overrides are applied last so they win.
    command.env_clear().current_dir(&request.cwd);
    for (name, value) in environment {
        command.env(name, value);
    }
    command.envs(&request.environment_overrides);
    if batch {
        // Set after the overrides: a request must not redirect the interpreter
        // to a different script than the one that was resolved and checked.
        command.env(BATCH_SCRIPT_ENV, &executable);
    }
    command
        .stdin(if request.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    windows::spawn_detached(&mut command).map_err(|error| SpawnFailure {
        reason: spawn_failure_reason(request, &error),
        message: format!(
            "cannot start {}: {error}",
            bounded_executable(&request.executable)
        ),
    })
}

/// Classify a CreateProcess failure into the Exec failure codes the processing
/// layer already recognizes. Exit codes are never interpreted here.
fn spawn_failure_reason(
    request: &aster_exec_client::ExecRequestV1,
    error: &std::io::Error,
) -> &'static str {
    let cwd = Path::new(&request.cwd);
    if !cwd.is_absolute() || !cwd.is_dir() {
        return "cwd_invalid";
    }
    let executable = Path::new(&request.executable);
    if executable.is_absolute() && !executable.exists() {
        return "executable_not_found";
    }
    if error.kind() == std::io::ErrorKind::NotFound {
        return "executable_not_found";
    }
    "spawn_failed"
}

fn bounded_executable(value: &str) -> String {
    value.chars().take(1024).collect()
}

fn base_status(spec: &SupervisorSpec, state: JobStateV1) -> JobStatusV1 {
    let mut status = JobStatusV1 {
        job: spec.job.clone(),
        state,
        caller_id: String::new(),
        principal_id: None,
        resolved_target: spec.job.target_id.clone(),
        execution_identity: String::new(),
        accepted_at_ms: 0,
        started_at_ms: None,
        finished_at_ms: None,
        exit_code: None,
        signal: None,
        reason_code: None,
        output_cursor: 0,
        guarantees: guarantees_for(&spec.execution_identity),
    };
    super::apply_spec(&mut status, Some(spec));
    status
}

/// Record a failure that happened before the payload ran. The job is a
/// terminal `Failed` with a recognized launch reason code, and the diagnostic
/// is retained as stderr evidence so an operator can see what failed.
fn write_launch_failure(
    spec: &SupervisorSpec,
    directory: &Path,
    identity: &SupervisorIdentity,
    sink: &Arc<Mutex<OutputSink>>,
    reason: &str,
    message: &str,
) -> std::io::Result<()> {
    let mut sink = sink_guard(sink);
    let _ = sink.append(OutputStreamV1::Stderr, message.as_bytes());
    // The status below publishes this cursor, so the bytes it names must be
    // durable first.
    let _ = sink.sync();
    let cursor = sink.cursor().0;
    sink.closed = true;
    drop(sink);
    let mut status = base_status(spec, JobStateV1::Failed);
    status.finished_at_ms = Some(now_ms());
    status.reason_code = Some(reason.into());
    status.output_cursor = cursor;
    write_status(
        directory,
        &StatusFile {
            version: JOB_LAYOUT_VERSION,
            job: status,
            output_truncated: false,
            supervisor: identity.clone(),
        },
    )
}

fn open_output(directory: &Path) -> std::io::Result<std::fs::File> {
    let mut file = windows::open_private_file(&directory.join(OUTPUT_FILE))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    file.seek(SeekFrom::End(0))?;
    Ok(file)
}

/// Replace `status.json` atomically. A reader sees either the previous or the
/// new complete document, never a torn one.
fn write_status(directory: &Path, status: &StatusFile) -> std::io::Result<()> {
    let temporary = directory.join(format!(".status-{}", uuid::Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec(status).map_err(std::io::Error::other)?;
    if let Err(error) = write_private_new(&temporary, &bytes) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    match std::fs::rename(&temporary, directory.join(STATUS_FILE)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn sink_guard(sink: &Arc<Mutex<OutputSink>>) -> MutexGuard<'_, OutputSink> {
    // A panic in one output reader must not stop the other stream or the
    // terminal status from being written.
    crate::platform::unpoisoned(sink.lock())
}

struct OutputSink {
    spool: aster_exec::spool::Spool,
    /// Output was appended since the last status publication.
    dirty: bool,
    closed: bool,
}

impl OutputSink {
    fn new(file: std::fs::File, max_payload_bytes: u64) -> std::io::Result<Self> {
        Ok(Self {
            spool: aster_exec::spool::Spool::from_file(file, max_payload_bytes)?,
            dirty: false,
            closed: false,
        })
    }

    fn append(&mut self, stream: OutputStreamV1, bytes: &[u8]) -> std::io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let before = (self.spool.next_sequence(), self.spool.truncated());
        if let Err(error) = self.spool.append(stream, bytes) {
            // Retained output is evidence, not job state. Stop accepting
            // output but let the run reach its real terminal outcome.
            self.closed = true;
            return Err(error);
        }
        self.dirty |= (self.spool.next_sequence(), self.spool.truncated()) != before;
        Ok(())
    }

    fn cursor(&self) -> (u64, bool) {
        (self.spool.next_sequence(), self.spool.truncated())
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.spool.sync()
    }
}

fn read_stream(
    mut reader: impl Read + Send + 'static,
    stream: OutputStreamV1,
    sink: Arc<Mutex<OutputSink>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buffer = [0u8; MAX_FRAME_BYTES];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let mut sink = sink_guard(&sink);
                    if sink.append(stream, &buffer[..count]).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

fn status_writer(
    directory: std::path::PathBuf,
    base: JobStatusV1,
    sink: Arc<Mutex<OutputSink>>,
    identity: SupervisorIdentity,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reported_flush_failure = false;
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(STATUS_INTERVAL);
            // Idle jobs write no status. While output flows, one flush and one
            // status publication per interval carry the cursor forward; the
            // cursor is published only after its bytes are durable.
            let snapshot = {
                let mut sink = sink_guard(&sink);
                if !sink.dirty {
                    continue;
                }
                if let Err(error) = sink.sync() {
                    if !reported_flush_failure {
                        tracing::warn!(target: "aster::exec", %error, "cannot flush Windows job output");
                        reported_flush_failure = true;
                    }
                    continue;
                }
                reported_flush_failure = false;
                sink.cursor()
            };
            let (cursor, truncated) = snapshot;
            let mut job = base.clone();
            job.output_cursor = cursor;
            if write_status(
                &directory,
                &StatusFile {
                    version: JOB_LAYOUT_VERSION,
                    job,
                    output_truncated: truncated,
                    supervisor: identity.clone(),
                },
            )
            .is_ok()
            {
                // Output appended while the status was being written keeps the
                // sink dirty for the next interval.
                let mut sink = sink_guard(&sink);
                if sink.cursor() == snapshot {
                    sink.dirty = false;
                }
            }
        }
    })
}

#[derive(Default)]
struct ControlFlags {
    cancelled: AtomicBool,
    timed_out: AtomicBool,
}

fn control_loop(
    directory: std::path::PathBuf,
    job: Arc<windows::JobObject>,
    execution_timeout_ms: Option<u64>,
    flags: Arc<ControlFlags>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let deadline =
            execution_timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms.max(1)));
        while !stop.load(Ordering::SeqCst) {
            // The marker is created by the backend with create-new semantics,
            // so repeated cancellation requests cannot extend or reset it.
            if std::fs::symlink_metadata(directory.join(CANCEL_FILE)).is_ok() {
                flags.cancelled.store(true, Ordering::SeqCst);
                let _ = windows::terminate_job(&job, 1);
                break;
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                flags.timed_out.store(true, Ordering::SeqCst);
                let _ = windows::terminate_job(&job, 1);
                break;
            }
            std::thread::sleep(CONTROL_INTERVAL);
        }
    })
}
