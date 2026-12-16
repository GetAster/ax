//! Kernel notifications for retained job changes. Notifications carry no job data.
#[cfg(feature = "service")]
use crate::contract::ExecErrorCodeV1;
use crate::contract::ExecErrorV1;
#[cfg(feature = "service")]
use std::io::Read;
use std::{
    ffi::CString,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, net::UnixStream},
    },
    path::Path,
};

pub(crate) fn write_frame(
    stream: &mut UnixStream,
    result: Result<(), ExecErrorV1>,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(&result).map_err(io::Error::other)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)
}
#[cfg(feature = "service")]
pub(crate) fn read_frame(stream: &mut UnixStream) -> io::Result<Result<(), ExecErrorV1>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "watch notification too large",
        ));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}
pub(crate) struct Watch {
    fd: OwnedFd,
}
impl Watch {
    pub(crate) fn open(directory: &Path) -> io::Result<Self> {
        // SAFETY: inotify_init1 takes no pointer arguments; the flags only
        // request close-on-exec and nonblocking. It returns a new inotify
        // descriptor or -1, checked on the next line.
        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is the descriptor inotify_init1 returned after the
        // error case returned above; ownership transfers here and the
        // OwnedFd closes it exactly once.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let path = CString::new(directory.as_os_str().as_bytes())?;
        let flags = libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_TO
            | libc::IN_ATTRIB
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF
            | libc::IN_ONLYDIR
            | libc::IN_DONT_FOLLOW;
        // SAFETY: the fd is the owned inotify descriptor, alive for the
        // call; the path is a valid NUL-terminated CString that outlives
        // the call; flags are integer constants.
        if unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }
    pub(crate) fn serve(self, mut stream: UnixStream) -> io::Result<()> {
        stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
        // The ready frame establishes subscription before the caller reads its snapshot.
        write_frame(&mut stream, Ok(()))?;
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: 0,
                    revents: 0,
                },
            ];
            // SAFETY: the fds array owns pollfd values valid for its
            // length; poll writes only the revents fields.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) };
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if fds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return Ok(());
            }
            if fds[0].revents & libc::POLLIN != 0 {
                let mut buffer = [0u8; 65536];
                for _ in 0..64 {
                    // SAFETY: buffer is a valid [u8; 65536] whose full
                    // extent the read may cover, and the owned inotify
                    // descriptor stays open for the duration of the call.
                    let count = unsafe {
                        libc::read(
                            self.fd.as_raw_fd(),
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                        )
                    };
                    if count < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(e);
                    }
                    if count == 0 {
                        break;
                    }
                    // Coalescing and overflow both request a complete cursor-based reread.
                }
                // The write can race the observer's close: the poll above saw
                // no hangup, but the peer may drop the socket before this
                // frame lands. A disconnected observer is the same clean
                // release as the poll hangup path, not a supervision failure.
                match write_frame(&mut stream, Ok(())) {
                    Ok(()) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

#[cfg(feature = "service")]
pub(crate) struct Subscription {
    receiver: tokio::sync::watch::Receiver<u64>,
    failure: std::sync::Arc<std::sync::Mutex<Option<ExecErrorV1>>>,
    socket: UnixStream,
    worker: Option<std::thread::JoinHandle<()>>,
}
#[cfg(feature = "service")]
impl Subscription {
    pub(crate) fn open(mut socket: UnixStream) -> Result<Self, ExecErrorV1> {
        let error = || {
            crate::service::error(
                ExecErrorCodeV1::SupervisorUnavailable,
                "job notification stream unavailable",
            )
        };
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|_| error())?;
        read_frame(&mut socket).map_err(|_| error())??;
        socket.set_read_timeout(None).map_err(|_| error())?;
        let mut reader = socket.try_clone().map_err(|_| error())?;
        let (sender, receiver) = tokio::sync::watch::channel(0u64);
        let failure = std::sync::Arc::new(std::sync::Mutex::new(None));
        let failed = failure.clone();
        let worker = std::thread::Builder::new()
            .name("ax-job-notifications".into())
            .spawn(move || {
                loop {
                    let result = read_frame(&mut reader).unwrap_or_else(|_| {
                        Err(crate::service::error(
                            ExecErrorCodeV1::SupervisorUnavailable,
                            "job notification stream closed",
                        ))
                    });
                    if let Err(error) = result {
                        *crate::unpoisoned(failed.lock()) = Some(error);
                        break;
                    }
                    sender.send_modify(|version| *version = version.wrapping_add(1));
                    if sender.is_closed() {
                        break;
                    }
                }
            })
            .map_err(|_| error())?;
        Ok(Self {
            receiver,
            failure,
            socket,
            worker: Some(worker),
        })
    }
}
#[cfg(feature = "service")]
#[async_trait::async_trait]
impl crate::service::RuntimeChanges for Subscription {
    fn mark_seen(&mut self) {
        self.receiver.borrow_and_update();
    }
    async fn changed(&mut self) -> Result<(), ExecErrorV1> {
        self.receiver.changed().await.map_err(|_| {
            crate::unpoisoned(self.failure.lock())
                .clone()
                .unwrap_or_else(|| {
                    crate::service::error(
                        ExecErrorCodeV1::SupervisorUnavailable,
                        "job notification stream closed",
                    )
                })
        })
    }
}
#[cfg(feature = "service")]
impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            eprintln!("Exec job notification worker panicked");
        }
    }
}
