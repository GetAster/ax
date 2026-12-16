//! Readiness sources for one supervisor: output, child exit, control and cgroup changes.
use std::{
    fs::File,
    io::{self, Read, Seek},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixListener,
    },
    time::Duration,
};
pub(crate) struct Wake {
    fd: OwnedFd,
}
impl Wake {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes no pointer arguments; the flags only
        // request close-on-exec and nonblocking behavior. It returns a
        // new descriptor or -1, checked on the next line.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: fd is the descriptor eventfd returned after the
            // error case returned above; ownership transfers here and the
            // OwnedFd closes it exactly once.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }
    pub(crate) fn signal(&self) {
        let one = 1u64;
        loop {
            // SAFETY: `one` is a live u64 valid for the 8 bytes the write
            // covers, and the owned descriptor stays open for the duration
            // of the call; eventfd writes carry no further preconditions.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
    pub(crate) fn clear(&self) -> io::Result<()> {
        let mut value = 0u64;
        loop {
            // SAFETY: `value` is a live u64 valid for the 8 bytes the read
            // covers, and the owned descriptor stays open for the duration
            // of the call.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), (&mut value as *mut u64).cast(), 8) };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    pub(crate) fn wait(
        &self,
        listener: &UnixListener,
        events: &mut [File],
        timeout: Option<Duration>,
    ) -> io::Result<()> {
        let mut fds = vec![
            libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        fds.extend(events.iter().map(|file| libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLPRI | libc::POLLERR,
            revents: 0,
        }));
        let timeout = timeout
            .map(|d| {
                d.as_millis()
                    .saturating_add(u128::from(d.subsec_nanos() % 1_000_000 != 0))
                    .min(i32::MAX as u128) as i32
            })
            .unwrap_or(-1);
        // SAFETY: the fds vector owns pollfd values initialized above; the
        // pointer is valid for fds.len() entries, poll writes only the
        // revents fields, and timeout is a plain integer.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        for (file, fd) in events.iter_mut().zip(&fds[2..]) {
            if fd.revents != 0 {
                clear_event(file)?;
            }
        }
        Ok(())
    }
}
pub(crate) fn clear_event(file: &mut File) -> io::Result<()> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(4096).read_to_end(&mut bytes)?;
    Ok(())
}
