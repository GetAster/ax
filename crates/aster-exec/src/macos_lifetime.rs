//! One process-group leader tied to its supervisor by a private lifetime socket.
//! The helper is established before database handles or worker threads exist.
use std::{
    io::{self, Read},
    os::fd::{AsRawFd, RawFd},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

pub(crate) struct LifetimeGroup {
    pid: libc::pid_t,
    stream: UnixStream,
    reaped: bool,
}

extern "C" fn catch_term(_: libc::c_int) {}

// This executes after fork and never enters Rust allocation, logging or unwinding.
// Only async-signal-safe system calls operate in the child.
unsafe fn child_main(fd: RawFd, parent_fd: RawFd) -> ! {
    // SAFETY: this runs in the child immediately after fork, before any
    // Rust runtime state is touched: every call is async-signal-safe and
    // operates only on inherited fds and libc state, never allocation,
    // logging or unwinding, per the contract above.
    unsafe {
        libc::close(parent_fd);
        if libc::setpgid(0, 0) != 0 {
            libc::_exit(125);
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = catch_term as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0 {
            libc::_exit(125);
        }
        let ready = [1u8];
        loop {
            if libc::write(fd, ready.as_ptr().cast(), 1) == 1 {
                break;
            }
            if *libc::__error() != libc::EINTR {
                libc::_exit(125);
            }
        }
        let mut byte = [0u8];
        loop {
            let read = libc::read(fd, byte.as_mut_ptr().cast(), 1);
            if read < 0 && *libc::__error() == libc::EINTR {
                continue;
            }
            // The supervisor sends no further protocol bytes. EOF or any other
            // event means the lifetime relationship is no longer intact.
            libc::kill(0, libc::SIGKILL);
            libc::_exit(125);
        }
    }
}

fn validate_child_reaping(action: &libc::sigaction) -> io::Result<()> {
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "incompatible child-reaping policy for lifetime helper",
        ));
    }
    Ok(())
}

impl LifetimeGroup {
    pub(crate) fn start() -> io::Result<Self> {
        // The internal supervisor entrypoint runs before Tokio installs signal
        // handlers. Auto-reaping or a custom reaper would invalidate PID pinning.
        let mut action = libc::sigaction::default();
        // SAFETY: the null new action installs nothing — the call reads
        // the current SIGCHLD handler into the valid &mut action
        // out-parameter, which the kernel writes before it is read below.
        if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } != 0 {
            return Err(io::Error::last_os_error());
        }
        validate_child_reaping(&action)?;
        Self::start_from_pair(UnixStream::pair())
    }

    fn start_from_pair(pair: io::Result<(UnixStream, UnixStream)>) -> io::Result<Self> {
        let (parent, child) = pair?;
        for fd in [parent.as_raw_fd(), child.as_raw_fd()] {
            // SAFETY: both fds belong to the live socket pair and stay
            // open for the call; F_SETFD/FD_CLOEXEC only marks the
            // descriptor, so it cannot fail memory-safely.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: after fork the child holds its own copies of both socket
        // descriptors; the child closes the parent's copy (parent_fd)
        // inside child_main and uses only its own end, while the parent
        // closes its copy of the child's end via drop(child) below. The
        // only post-fork work this process performs is the child branch
        // calling child_main, whose async-signal-safe contract is stated
        // above; no allocation or non-async-signal-safe call happens in
        // the child between fork and _exit, and the parent branch
        // continues with ordinary safe Rust while the child never returns.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: only the forked child reaches this branch, with the
            // pair's two raw fds; child_main _exits and never returns.
            unsafe { child_main(child.as_raw_fd(), parent.as_raw_fd()) }
        }
        drop(child);
        Self::await_ready(pid, parent, Duration::from_secs(5))
    }

    fn await_ready(pid: libc::pid_t, stream: UnixStream, timeout: Duration) -> io::Result<Self> {
        let mut group = Self {
            pid,
            stream,
            reaped: false,
        };
        group.stream.set_nonblocking(true)?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "lifetime helper readiness timed out",
                    )
                })?;
            let mut descriptor = libc::pollfd {
                fd: group.fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: the descriptor is live for the call, the nfds
            // argument matches the single-element slice, and poll writes
            // revents only inside the same descriptor.
            let result = unsafe {
                libc::poll(
                    &mut descriptor,
                    1,
                    remaining.as_millis().max(1).min(i32::MAX as u128) as i32,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if result == 0 {
                continue;
            }
            let mut byte = [0u8];
            match group.stream.read(&mut byte) {
                Ok(1) if byte == [1] => return Ok(group),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "lifetime helper exited before readiness",
                    ));
                }
            }
        }
    }

    pub(crate) fn pid(&self) -> libc::pid_t {
        self.pid
    }
    pub(crate) fn fd(&self) -> RawFd {
        if self.reaped {
            -1
        } else {
            self.stream.as_raw_fd()
        }
    }
    pub(crate) fn exited(&self) -> io::Result<bool> {
        if self.reaped {
            return Ok(false);
        }
        loop {
            let mut info = libc::siginfo_t::default();
            // SAFETY: waitid writes the siginfo through the valid &mut
            // pointer only when it returns 0, and P_PID plus WEXITED makes
            // si_pid meaningful; the siginfo is read only after success.
            if unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid as u32,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            } == 0
            {
                // SAFETY: waitid returned 0 above, so the siginfo is
                // populated for this P_PID wait and si_pid reads valid
                // memory.
                return Ok(unsafe { info.si_pid() } == self.pid);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// The helper remains our unreaped child until after group signalling, so its
    /// PID cannot be recycled into an unrelated process group during cleanup.
    pub(crate) fn cleanup(&mut self) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        // SAFETY: kill has no preconditions on the pid argument; a negative
        // pid signals the whole process group, and ESRCH just means it is
        // already gone.
        let result = if unsafe { libc::kill(-self.pid, libc::SIGKILL) } == 0 {
            Ok(())
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(error)
            }
        };
        // Startup may have failed before setpgid. The child PID is still pinned.
        // SAFETY: kill has no preconditions on the pid argument; a direct
        // pid targets just the child, and ESRCH only means it already
        // exited.
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
        }
        loop {
            let mut status = 0;
            // SAFETY: waitpid reaps the pinned child into the valid &mut
            // status out-parameter; the pid cannot be recycled because the
            // child has not been reaped, per the invariant above.
            let waited = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if waited == self.pid {
                self.reaped = true;
                return result;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}
impl Drop for LifetimeGroup {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("lifetime helper cleanup failed: {error}");
        }
    }
}
