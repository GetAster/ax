use std::{fmt, io};

use crate::{sdk, transfer};

/// Failures while authorizing a workspace, receiving it, or binding it to a job.
#[derive(Debug)]
#[non_exhaustive]
#[deny(missing_docs)]
pub enum Error {
    /// A local filesystem or I/O operation failed.
    Io(io::Error),
    /// The native Portal transfer service refused or failed an operation.
    Native(transfer::Error),
    /// The Aster SDK could not lend the incoming call's transport: the call
    /// is over or its server has shut down.
    Aster(sdk::Error),
    /// A task performing workspace I/O failed to finish normally.
    Worker(tokio::task::JoinError),
    /// Workspace state could not be serialized or decoded.
    Json(serde_json::Error),
    /// The named path field cannot be sent as UTF-8.
    NonUtf8Path(&'static str),
    /// The execution request and the retained workspace binding disagree.
    InvalidJobBinding,
    /// The job belongs to a different execution target.
    WrongJobTarget,
    /// The workspace authority was withdrawn before the operation.
    Withdrawn,
    /// The job status does not belong to the authorized job, target or caller.
    StatusMismatch,
    /// The native readiness receipt omits the authorized input digest.
    MissingInputDigest,
    /// The native readiness receipt identifies different input bytes.
    DigestMismatch,
    /// The native readiness receipt belongs to another receiver or operation.
    ReceiptMismatch,
    /// The supplied node identity could not be decoded as 32 bytes.
    InvalidNodeIdentity,
    /// The live transfer identifies a different endpoint, operation or destination.
    LiveIdentityMismatch,
    /// The live transfer uses a policy different from the authorized request.
    LivePolicyMismatch,
    /// The destination root changed after it was prepared.
    DestinationChanged,
    /// The durable workspace binding database could not complete an operation.
    Database(Box<redb::Error>),
    /// The retained state cannot authorize this workspace operation.
    State(&'static str),
    /// Capacity could not be established for a path.
    Capacity {
        /// The path whose containing filesystem was checked.
        path: std::path::PathBuf,
        /// Why the filesystem could not report usable capacity.
        reason: &'static str,
    },
    /// An I/O operation failed while determining capacity.
    CapacityIo {
        /// The failed capacity query, including its path.
        operation: String,
        /// The underlying operating-system error.
        source: io::Error,
    },
}

/// Result of a workspace operation, with a workspace error by default.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Native(error) => error.fmt(f),
            Self::Aster(error) => error.fmt(f),
            Self::Worker(error) => error.fmt(f),
            Self::Json(error) => error.fmt(f),
            Self::NonUtf8Path(field) => write!(f, "{field} path is not UTF-8"),
            Self::InvalidJobBinding => f.write_str("invalid job binding"),
            Self::WrongJobTarget => f.write_str("job target differs from verified runner"),
            Self::Withdrawn => f.write_str("workspace authority withdrawn"),
            Self::StatusMismatch => f.write_str("status belongs to another job, target or caller"),
            Self::MissingInputDigest => f.write_str("native readiness has no input digest"),
            Self::DigestMismatch => {
                f.write_str("native readiness differs from authorized request digest")
            }
            Self::ReceiptMismatch => {
                f.write_str("native readiness differs from authorized receiver or operation")
            }
            Self::InvalidNodeIdentity => f.write_str("node identity must contain 32 bytes"),
            Self::LiveIdentityMismatch => {
                f.write_str("live transfer identity or destination differs from authorized request")
            }
            Self::LivePolicyMismatch => {
                f.write_str("live transfer policy differs from authorized request")
            }
            Self::DestinationChanged => f.write_str("prepared destination root changed"),
            Self::Database(error) => error.fmt(f),
            Self::State(reason) => f.write_str(reason),
            Self::Capacity { path, reason } => write!(f, "{reason}: {}", path.display()),
            Self::CapacityIo { operation, .. } => f.write_str(operation),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => std::error::Error::source(error),
            Self::Native(error) => std::error::Error::source(error),
            Self::Aster(error) => std::error::Error::source(error),
            Self::Worker(error) => std::error::Error::source(error),
            Self::Json(error) => std::error::Error::source(error),
            Self::Database(error) => std::error::Error::source(error.as_ref()),
            Self::CapacityIo { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<transfer::Error> for Error {
    fn from(error: transfer::Error) -> Self {
        Self::Native(error)
    }
}

impl From<sdk::Error> for Error {
    fn from(error: sdk::Error) -> Self {
        Self::Aster(error)
    }
}

impl From<tokio::task::JoinError> for Error {
    fn from(error: tokio::task::JoinError) -> Self {
        Self::Worker(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl Error {
    pub(crate) fn database(error: impl Into<redb::Error>) -> Self {
        Self::Database(Box::new(error.into()))
    }
}
