use std::{fmt, io};

/// Result of a private-key storage or validation operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Failure to validate, generate or store a private key.
#[derive(Debug)]
#[non_exhaustive]
#[deny(missing_docs)]
pub enum Error {
    /// The profile name failed operator-configuration validation.
    InvalidProfile(aster_config::Error),
    /// A supplied root seed could not be decoded as 32 hexadecimal bytes.
    InvalidSeed,
    /// The `AX_KEYSTORE` value is neither `os` nor `file`.
    InvalidBackend(String),
    /// The requested backend is unavailable on this platform or installation.
    BackendUnavailable(&'static str),
    /// The backing store already holds a key or a conflicting key file.
    AlreadyExists(String),
    /// The operating system could not supply key-generation randomness.
    Random(getrandom::Error),
    /// A filesystem operation failed.
    Io(io::Error),
    /// The system keyring returned an error.
    #[cfg(any(target_os = "macos", windows))]
    NativeBackend(keyring_core::Error),
    /// System keyring state failed a check made by this crate.
    #[cfg(any(target_os = "macos", windows))]
    Backend(String),
    /// A Windows private path or access control entry failed validation.
    #[cfg(windows)]
    InvalidPrivateState(String),
    /// A Windows API returned an error while handling private state.
    #[cfg(windows)]
    Windows {
        /// The name of the failed operation.
        operation: &'static str,
        /// The Windows error code returned by that operation.
        code: u32,
    },
    /// An operation failed with a typed cause.
    Context {
        /// The operation that failed, including its path when available.
        operation: String,
        /// The failure reported by the operation.
        source: Box<Self>,
    },
}

impl Error {
    /// Return the underlying error after peeling operation context.
    pub fn root_cause(&self) -> &Self {
        let mut error = self;
        while let Self::Context { source, .. } = error {
            error = source;
        }
        error
    }

    pub(crate) fn at(self, operation: impl Into<String>) -> Self {
        Self::Context {
            operation: operation.into(),
            source: Box::new(self),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(error) => error.fmt(f),
            Self::InvalidSeed => f.write_str("a root key is 64 hex characters"),
            Self::InvalidBackend(value) => write!(
                f,
                "{} must be `os` or `file`, not `{value}`",
                crate::STORE_ENV
            ),
            Self::BackendUnavailable(message) => f.write_str(message),
            Self::AlreadyExists(message) => f.write_str(message),
            Self::Random(error) => write!(f, "OS random number generator: {error}"),
            Self::Io(error) => error.fmt(f),
            #[cfg(any(target_os = "macos", windows))]
            Self::NativeBackend(error) => error.fmt(f),
            #[cfg(any(target_os = "macos", windows))]
            Self::Backend(message) => f.write_str(message),
            #[cfg(windows)]
            Self::InvalidPrivateState(message) => f.write_str(message),
            #[cfg(windows)]
            Self::Windows { operation, code } => {
                write!(f, "{operation} failed with Windows error {code}")
            }
            Self::Context { operation, .. } => f.write_str(operation),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidProfile(error) => std::error::Error::source(error),
            Self::Io(error) => std::error::Error::source(error),
            #[cfg(any(target_os = "macos", windows))]
            Self::NativeBackend(error) => std::error::Error::source(error),
            Self::Context { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(any(target_os = "macos", windows))]
impl From<keyring_core::Error> for Error {
    fn from(error: keyring_core::Error) -> Self {
        Self::NativeBackend(error)
    }
}
