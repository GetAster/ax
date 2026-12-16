//! Which harness program `ax agent setup` saw its session running, recorded
//! so a later supervised launch runs the same harness instead of whichever
//! file of that name comes first on the launch search path.
//!
//! The running file is versioned (Claude Code's `CLAUDE_CODE_EXECPATH`, a
//! Codex release directory) and pruned after updates, so setup records the
//! stable launcher that resolves to it: the first `<dir>/<name>` on setup's
//! own search list whose canonical file is the running one, as written.
//!
//! opencode is the exception: its tool shells run as children of the
//! opencode server, whose executable is already the stable
//! `~/.opencode/bin/opencode` an update replaces in place (observed on
//! opencode 2.2.5), so the walk's answer is recorded as found. The search
//! list does not include `~/.opencode/bin`.

use std::path::{Path, PathBuf};

/// How many parent processes the Codex and opencode walks inspect.
const MAX_ANCESTORS: usize = 16;

/// The stable launcher of the harness session this process runs in. `None`
/// outside a session of `harness`; `Some(Err(reason))` when the session's
/// program could not be found under a stable name.
pub async fn detect(harness: &str) -> Option<std::result::Result<PathBuf, String>> {
    crate::messaging::selection::session_id(harness)?;
    let directories = super::discovery_search_directories();
    Some(match harness {
        "claude" => {
            let Some(running) = std::env::var_os("CLAUDE_CODE_EXECPATH") else {
                return Some(Err(
                    "this Claude Code session does not export CLAUDE_CODE_EXECPATH".into(),
                ));
            };
            let running = PathBuf::from(running);
            stable_launcher("claude", &running, &directories).ok_or_else(|| {
                format!(
                    "no `claude` on PATH or in the account's tool directories resolves to the running {}",
                    running.display()
                )
            })
        }
        "codex" => {
            let running = ancestor_executable(std::process::id(), "codex");
            let mut found = running
                .as_deref()
                .and_then(|running| stable_launcher("codex", running, &directories));
            // The walk fails inside a sandbox with its own PID namespace; the
            // session's version still identifies its program.
            if found.is_none()
                && let Ok(version) = std::env::var("CODEX_VERSION")
                && !version.is_empty()
            {
                found = reporting_version("codex", &version, &directories).await;
            }
            found.ok_or_else(|| match running {
                Some(running) => format!(
                    "no `codex` on PATH or in the account's tool directories resolves to the running {} or reports this session's CODEX_VERSION",
                    running.display()
                ),
                None => "the running `codex` is not among this process's parents (a sandboxed setup cannot see them), and no `codex` on PATH or in the account's tool directories reports this session's CODEX_VERSION".into(),
            })
        }
        "opencode" => ancestor_executable(std::process::id(), "opencode")
            .ok_or_else(|| "the running `opencode` is not among this process's parents".to_owned()),
        _ => return None,
    })
}

/// The first `<directory>/<name>` whose canonical file is `running`'s, as
/// written.
pub(crate) fn stable_launcher(
    name: &str,
    running: &Path,
    directories: &[PathBuf],
) -> Option<PathBuf> {
    let running = std::fs::canonicalize(running).ok()?;
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{name}.exe"), name.to_owned()]
    } else {
        vec![name.to_owned()]
    };
    directories
        .iter()
        .filter(|directory| directory.is_absolute())
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|candidate| std::fs::canonicalize(candidate).ok().as_ref() == Some(&running))
}

/// The first `<directory>/<name>` whose `--version` output names `version`
/// as a whole word.
async fn reporting_version(name: &str, version: &str, directories: &[PathBuf]) -> Option<PathBuf> {
    for candidate in directories
        .iter()
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(name))
        .filter(|candidate| candidate.is_file())
    {
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new(&candidate)
                .arg("--version")
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if let Ok(Ok(output)) = output
            && String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .any(|word| word == version)
        {
            return Some(candidate);
        }
    }
    None
}

/// The executable of the nearest parent of `start`, up to [`MAX_ANCESTORS`]
/// levels, whose file name is `name`. `None` when the walk cannot read a
/// parent or finds none.
pub(crate) fn ancestor_executable(start: u32, name: &str) -> Option<PathBuf> {
    let mut pid = start;
    for _ in 0..MAX_ANCESTORS {
        pid = parent(pid)?;
        if pid == 0 {
            return None;
        }
        if let Some(executable) = executable(pid)
            && executable.file_name() == Some(std::ffi::OsStr::new(name))
        {
            return Some(executable);
        }
        if pid == 1 {
            return None;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parent(pid: u32) -> Option<u32> {
    // `pid (comm) state ppid …`; the command name may hold spaces and `)`.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut fields = stat.get(stat.rfind(')')? + 1..)?.split_whitespace();
    fields.next()?;
    fields.next()?.parse().ok()
}

#[cfg(target_os = "linux")]
fn executable(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn parent(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is a zeroed `proc_bsdinfo` of exactly `size` bytes,
    // and it is read only when the call filled all of them.
    let filled = unsafe {
        libc::proc_pidinfo(
            libc::c_int::try_from(pid).ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // SAFETY: the call filled exactly `size` bytes (checked by the
    // `filled == size` gate), so the buffer holds a fully written
    // proc_bsdinfo.
    (filled == size).then(|| unsafe { info.assume_init() }.pbi_ppid)
}

#[cfg(target_os = "macos")]
fn executable(pid: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is writable for the length passed.
    let length = unsafe {
        libc::proc_pidpath(
            libc::c_int::try_from(pid).ok()?,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
    buffer.truncate(length);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buffer)))
}

/// No process walk elsewhere; setup records nothing for a Codex session.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn parent(_: u32) -> Option<u32> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn executable(_: u32) -> Option<PathBuf> {
    None
}
