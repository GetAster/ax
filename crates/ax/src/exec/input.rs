use aster_cli_kit::{Error, Result};
use aster_exec_client::MAX_STDIN_BYTES;
use std::io::{IsTerminal, Read};

pub(super) fn read(enabled: bool) -> Result<Option<Vec<u8>>> {
    let stdin = std::io::stdin();
    if enabled {
        return bounded(stdin.lock(), MAX_STDIN_BYTES).map(Some);
    }
    #[cfg(unix)]
    if !stdin.is_terminal() {
        use std::os::unix::fs::MetadataExt;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes the stat through the valid pointer only
        // when it returns 0, checked below before assume_init reads it.
        if unsafe { libc::fstat(libc::STDIN_FILENO, stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: fstat returned 0 above, so the MaybeUninit holds a
        // fully written stat.
        let stat = unsafe { stat.assume_init() };
        // dev_t is u32 on macOS and u64 on Linux.
        #[allow(clippy::unnecessary_cast)]
        let device = stat.st_rdev as u64;
        if stat.st_mode & libc::S_IFMT == libc::S_IFCHR
            && device == std::fs::metadata("/dev/null")?.rdev()
        {
            return Ok(None);
        }
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // Accept EOF from closed harness pipes, but never wait on an open pipe.
        // SAFETY: the single pollfd is live for the call and the nfds
        // argument matches it; poll writes revents only inside the same
        // descriptor.
        let ready = unsafe { libc::poll(&mut fd, 1, 0) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut byte = [0];
        if ready > 0
            && fd.revents & (libc::POLLIN | libc::POLLHUP) != 0
            && stdin.lock().read(&mut byte)? == 0
        {
            return Ok(None);
        }
        return Err(Error::usage(
            "redirected stdin requires --stdin; use </dev/null when no input is intended",
        ));
    }
    #[cfg(not(unix))]
    if !stdin.is_terminal() {
        return Err(Error::usage("redirected stdin requires --stdin"));
    }
    Ok(None)
}

fn bounded(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::usage(format!(
            "stdin exceeds the {limit}-byte request limit; move files with `ax workspace push`, not stdin (no job submitted)"
        )));
    }
    Ok(bytes)
}
