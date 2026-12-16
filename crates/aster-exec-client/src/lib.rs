#![deny(missing_docs)]
#![forbid(unsafe_code)]
//! Reusable authenticated Exec v1 client. Cloning keeps the same RPC connection.
pub use aster_exec_contract::*;
use ax_runtime::sdk::{
    self,
    rpc::{CallOptions, ResponseStream, RpcConnection, RpcStatus, StreamHeader},
};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;

#[derive(Debug)]
/// An error returned by an Exec client or by a remote service.
pub enum Error {
    /// The underlying connection or RPC stream failed.
    Transport(sdk::Error),
    /// The remote RPC returned a non-success trailer.
    Status(RpcStatus),
    /// The client could not represent the requested options on the wire.
    InvalidOptions(&'static str),
    /// The request or response could not be encoded or decoded as JSON.
    Encoding(serde_json::Error),
    /// The Exec service refused the operation and returned a typed error.
    Exec(ExecErrorV1),
}
impl Error {
    /// Transport failures, expired calls and UNAVAILABLE require a fresh connection.
    /// A deadline leaves command acceptance uncertain; only observations may retry.
    /// Authentication and permission trailers remain explicit denials.
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Transport(sdk::Error::Connection(_) | sdk::Error::Transport(_))
                | Self::Status(RpcStatus { code: 4 | 14, .. })
        )
    }

    /// The SDK's outcome of a call: a trailer is the remote status, whatever
    /// else failed is the transport's.
    fn from_sdk(error: sdk::Error) -> Self {
        match error {
            sdk::Error::Rpc {
                code,
                message,
                details,
            } => {
                let (detail_keys, detail_values) = details.into_iter().unzip();
                Self::Status(RpcStatus {
                    code,
                    message,
                    detail_keys,
                    detail_values,
                })
            }
            other => Self::Transport(other),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => e.fmt(f),
            Self::Status(status) => write!(f, "RPC status {}: {}", status.code, status.message),
            Self::InvalidOptions(message) => f.write_str(message),
            Self::Encoding(e) => e.fmt(f),
            Self::Exec(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
/// Result of an operation through the authenticated Exec client.
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone)]
/// Exec v1 calls over a shared, authenticated RPC connection.
pub struct Client {
    connection: RpcConnection,
    call_timeout: Duration,
    on_behalf_of: Option<String>,
}
impl Client {
    /// Make Exec calls on this authenticated connection. Exec is a shared
    /// service: calls carry no logical-session id.
    pub fn new(connection: RpcConnection) -> Self {
        Self {
            connection,
            call_timeout: Duration::from_secs(30),
            on_behalf_of: None,
        }
    }
    /// The pooled transport connection used by this client.
    pub fn connection(&self) -> &RpcConnection {
        &self.connection
    }
    /// Connection/setup timeouts belong to the caller; this bounds control RPCs,
    /// independently of the server-side execution timeout in each request.
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }
    /// Call on behalf of a user: every call carries `jwt` in the
    /// `aster-on-behalf-of` metadata entry. For a gateway edge holding
    /// `aster.gateway`; the target runs the call as the token's `iss|sub`
    /// under the Exec grant naming it. Control calls and watch carry it.
    pub fn on_behalf_of(mut self, jwt: impl Into<String>) -> Self {
        self.on_behalf_of = Some(jwt.into());
        self
    }
    async fn call<A: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        request: &A,
    ) -> Result<R> {
        let bytes = serde_json::to_vec(request).map_err(Error::Encoding)?;
        let options = self.options(Some(self.call_timeout))?;
        let reply = self
            .connection
            .unary_with(&header(method), bytes, &options)
            .await
            .map_err(Error::from_sdk)?;
        let result: std::result::Result<R, ExecErrorV1> =
            serde_json::from_slice(&reply).map_err(Error::Encoding)?;
        result.map_err(Error::Exec)
    }
    fn options(&self, timeout: Option<Duration>) -> Result<CallOptions> {
        let mut options = CallOptions::new();
        if let Some(timeout) = timeout {
            // The C ABI's call deadline is 1..=u32::MAX milliseconds; the SDK
            // reads a zero deadline as none, so a zero is refused here.
            let millis = u32::try_from(timeout.as_millis())
                .ok()
                .filter(|value| *value > 0)
                .ok_or(Error::InvalidOptions(
                    "RPC deadline must be 1..=4294967295 milliseconds",
                ))?;
            options = options.deadline(Duration::from_millis(u64::from(millis)));
        }
        if let Some(jwt) = &self.on_behalf_of {
            if u32::try_from(jwt.len()).is_err() {
                return Err(Error::InvalidOptions(
                    "on-behalf-of token exceeds ABI length",
                ));
            }
            options = options.on_behalf_of(jwt.as_str());
        }
        Ok(options)
    }
    /// List the execution targets visible to the authenticated caller.
    pub async fn targets(&self) -> Result<Vec<TargetRefV1>> {
        self.call("targets", &()).await
    }
    /// Read the backend status, available profiles and limits for a target.
    pub async fn capabilities(&self, target: &TargetRefV1) -> Result<TargetCapabilitiesV1> {
        self.call("capabilities", target).await
    }
    /// Retry a failed/ambiguous submission with this exact request, including ID.
    /// This method never generates a replacement ID or retries automatically.
    pub async fn submit(&self, request: &ExecRequestV1) -> Result<JobRefV1> {
        request.validate().map_err(Error::Exec)?;
        self.call("submit", request).await
    }
    /// Read the latest retained state of a job.
    pub async fn status(&self, job: &JobRefV1) -> Result<JobStatusV1> {
        self.call("status", job).await
    }
    /// Read a page of retained stdout and stderr from the requested cursor.
    pub async fn output(&self, request: &OutputRequestV1) -> Result<OutputPageV1> {
        self.call("output", request).await
    }
    /// Request cancellation and return the service’s acknowledgement.
    pub async fn cancel(&self, request: &CancelRequestV1) -> Result<CancelReceiptV1> {
        self.call("cancel", request).await
    }
    /// Subscribe to sequenced output and state on the pooled RPC connection.
    pub async fn watch(&self, request: &WatchRequestV1) -> Result<WatchStream> {
        let options = self.options(None)?;
        let bytes = serde_json::to_vec(request).map_err(Error::Encoding)?;
        let inner = self
            .connection
            .server_stream_with(&header("watch"), bytes, &options)
            .await
            .map_err(Error::from_sdk)?;
        Ok(WatchStream {
            inner,
            finished: false,
        })
    }
}

/// The header of an Exec v1 call: the shared service, no session, no wire
/// deadline of its own (the call options carry the budget).
fn header(method: &str) -> StreamHeader {
    StreamHeader {
        service: SERVICE_NAME.into(),
        method: method.into(),
        version: SERVICE_VERSION as i32,
        call_id: 0,
        deadline: 0,
        serialization_mode: 0,
        metadata_keys: Vec::new(),
        metadata_values: Vec::new(),
        session_id: 0,
    }
}

/// One subscription to the retained output and state changes of a job.
pub struct WatchStream {
    inner: ResponseStream,
    finished: bool,
}
impl WatchStream {
    /// None means an OK RPC trailer. Callers still verify the terminal job/cursor.
    ///
    /// Cancel-safe: a caller's wait that is dropped consumes no frame, and the
    /// subscription stays open. Dropping the stream cancels it.
    pub async fn next(&mut self) -> Option<Result<JobEventV1>> {
        if self.finished {
            return None;
        }
        match self.inner.next().await {
            None => {
                self.finished = true;
                None
            }
            Some(Ok(frame)) => Some(
                serde_json::from_slice::<std::result::Result<JobEventV1, ExecErrorV1>>(&frame)
                    .map_err(Error::Encoding)
                    .and_then(|event| event.map_err(Error::Exec)),
            ),
            Some(Err(error)) => {
                self.finished = true;
                Some(Err(Error::from_sdk(error)))
            }
        }
    }
}

/// Construct a direct argv request; no shell is inserted and stdin is closed.
pub fn request(
    target: impl Into<String>,
    cwd: impl Into<String>,
    executable: impl Into<String>,
    argv: Vec<String>,
) -> ExecRequestV1 {
    ExecRequestV1 {
        request_id: uuid::Uuid::new_v4().to_string(),
        target_id: target.into(),
        profile: None,
        cwd: cwd.into(),
        executable: executable.into(),
        argv,
        environment_overrides: Default::default(),
        stdin_bytes: None,
        execution_timeout_ms: None,
        output_limit_bytes: None,
        on_behalf_of: None,
    }
}
