//! Failures from platform identity and private-state operations.

use std::{fmt, io};

/// Platform operation result with a classified failure.
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Failure category used by callers when reporting a platform error.
pub enum ErrorKind {
    /// An operating-system call or other platform operation failed.
    Failure,
    /// The supplied value or path does not meet the operation’s requirements.
    Usage,
    /// The account, ownership or permissions check refused access.
    Denied,
    /// The required endpoint or platform facility is unavailable.
    Unavailable,
}

/// A platform failure with its original I/O cause, when one is available.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    hint: Option<String>,
    source: Option<io::Error>,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: None,
            source: None,
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Usage, message)
    }

    #[cfg(unix)]
    pub(crate) fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Return the category of this failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the message suitable for reporting at the caller boundary.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Return the recovery hint, if the platform operation supplied one.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Borrow the original operating-system error when available.
    pub fn io_source(&self) -> Option<&io::Error> {
        self.source.as_ref()
    }
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Self {
            kind: ErrorKind::Failure,
            message: source.to_string(),
            hint: None,
            source: Some(source),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}
