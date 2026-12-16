//! Bounded local protocol between the unprivileged API and one job supervisor.

use crate::contract::{CancelReceiptV1, JobStatusV1, OutputPageV1};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
/// Request sent over the local supervisor control socket.
pub enum ControlRequestV1 {
    /// Read the retained job status.
    Status,
    /// Read a bounded page of retained output.
    Output {
        /// First output sequence to include.
        cursor: u64,
        /// Page budget in bytes.
        max_bytes: u32,
    },
    /// Request graceful cancellation, with an optional escalation delay.
    Cancel {
        /// Milliseconds allowed before escalating to a forced stop.
        grace_ms: Option<u32>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
/// Response returned by a local supervisor.
pub enum ControlResponseV1 {
    /// Current retained status of the job.
    Status(Box<JobStatusV1>),
    /// Requested page of captured stdout and stderr.
    Output(OutputPageV1),
    /// Acknowledgement of the cancellation request.
    Cancel(CancelReceiptV1),
    /// Typed failure from the supervisor.
    Error(crate::contract::ExecErrorV1),
}

/// Accepted sockets can inherit O_NONBLOCK on Darwin. Switch to blocking IO
/// with one deadline for the entire bounded frame, including slow clients.
pub(crate) fn read_request(stream: &mut UnixStream) -> io::Result<ControlRequestV1> {
    stream.set_nonblocking(false)?;
    let deadline = Instant::now() + Duration::from_millis(50);
    read_request_frame(|buffer| {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "control read deadline"))?;
        stream.set_read_timeout(Some(remaining))?;
        stream.read(buffer)
    })
}
fn read_request_frame(
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> io::Result<ControlRequestV1> {
    let mut bytes = Vec::new();
    loop {
        let mut buffer = [0u8; 4097];
        let size = read(&mut buffer[..4097 - bytes.len()])?;
        if size == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..size]);
        if bytes.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control request too large",
            ));
        }
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid control request"))
}

pub(crate) fn write_response(
    stream: &mut UnixStream,
    response: &ControlResponseV1,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut written = 0;
    while written < bytes.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "control write deadline"))?;
        stream.set_write_timeout(Some(remaining))?;
        let count = stream.write(&bytes[written..])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "control socket closed",
            ));
        }
        written += count;
    }
    stream.flush()
}

/// Send one bounded request to the local control socket and read its response.
pub fn call(path: &Path, request: &ControlRequestV1) -> io::Result<ControlResponseV1> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let bytes = serde_json::to_vec(request).map_err(io::Error::other)?;
    if bytes.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local request too large",
        ));
    }
    stream.write_all(&bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut response = Vec::new();
    stream
        .take(crate::contract::MAX_LOCAL_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut response)?;
    if response.len() > crate::contract::MAX_LOCAL_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "local response too large",
        ));
    }
    serde_json::from_slice(&response).map_err(|error| {
        io::Error::new(
            if error.is_eof() {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            },
            error,
        )
    })
}
