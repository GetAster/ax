#![deny(missing_docs)]
//! Shared diagnostics for the CLI and local service protocols.
//!
//! Converting an error retains its cause chain. Recognized platform and
//! library errors supply the classification and any structured context.

use std::fmt;

use serde::Serialize;
use serde_json::json;

/// Result with a shared diagnostic as its default error.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Stable failure categories shared by JSON output and process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Anything not classified below.
    Failure,
    /// Invalid arguments or an operation impossible in this mode.
    Usage,
    /// A named profile, key, node or job does not exist.
    NotFound,
    /// Authentication or authorisation refused.
    Denied,
    /// A peer, daemon or service could not be reached.
    Unavailable,
    /// Cancelled by the user (Ctrl-C, `q`).
    Cancelled,
}

impl ErrorKind {
    /// Exit status for this category when the CLI reports it as an error.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Failure => 1,
            Self::Usage => 2,
            Self::NotFound => 3,
            Self::Denied => 4,
            Self::Unavailable => 5,
            Self::Cancelled => 130,
        }
    }
}

/// An operator-facing error with ordered causes and optional structured context.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    causes: Vec<String>,
    hint: Option<String>,
    details: Option<serde_json::Value>,
    io_source: Option<std::sync::Arc<std::io::Error>>,
}

impl Error {
    /// Construct a diagnostic with no source, hint or structured details.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            causes: Vec::new(),
            hint: None,
            details: None,
            io_source: None,
        }
    }

    /// Report invalid input or an operation unavailable in the caller's mode.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Usage, message)
    }

    /// Report an absent named resource.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    /// Add an operator-facing recovery hint.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Set the category while preserving the message and context.
    pub fn with_kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }

    /// Structured application error context carried across local tool transports.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
    /// Machine-readable context supplied by the reporting operation.
    pub fn details(&self) -> Option<&serde_json::Value> {
        self.details.as_ref()
    }

    /// Stable category of this diagnostic.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Outermost message in the error chain.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Typed local cause for recovery decisions; excluded from serialized errors.
    pub fn io_source(&self) -> Option<&std::io::Error> {
        self.io_source.as_deref()
    }

    /// Serialize this diagnostic as the CLI's top-level `error` object.
    pub fn to_json(&self) -> serde_json::Value {
        let mut value = json!({"error": {
            "kind": self.kind,
            "message": self.message,
            "causes": self.causes,
            "hint": self.hint,
        }});
        if let Some(details) = &self.details {
            value["error"]["details"] = details.clone();
        }
        value
    }

    /// Remaining cause messages in outermost-to-innermost order.
    pub fn causes(&self) -> &[String] {
        &self.causes
    }

    /// Recovery guidance attached by the operation, when provided.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        for cause in &self.causes {
            write!(f, ": {cause}")?;
        }
        Ok(())
    }
}

// Any `std::error::Error` or `anyhow::Error`. `Error` deliberately does not
// implement `std::error::Error`, so this does not overlap the reflexive
// `From<T> for T`.
impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(e: E) -> Self {
        let e: anyhow::Error = e.into();
        #[cfg(feature = "platform-errors")]
        let platform = e
            .chain()
            .find_map(|cause| cause.downcast_ref::<ax_platform::Error>());
        let io_source = e
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(copy_io_error);
        let mut chain = e.chain().map(ToString::to_string);
        let diagnostic = Self {
            kind: ErrorKind::Failure,
            message: chain.next().unwrap_or_default(),
            causes: chain.collect(),
            hint: None,
            details: None,
            io_source,
        };
        #[cfg(feature = "platform-errors")]
        if let Some(error) = platform {
            use ax_platform::ErrorKind as PlatformKind;
            let kind = match error.kind() {
                PlatformKind::Failure => ErrorKind::Failure,
                PlatformKind::Usage => ErrorKind::Usage,
                PlatformKind::Denied => ErrorKind::Denied,
                PlatformKind::Unavailable => ErrorKind::Unavailable,
            };
            return Self {
                kind,
                hint: error.hint().map(str::to_owned),
                io_source: error
                    .io_source()
                    .map(copy_io_error)
                    .or(diagnostic.io_source),
                ..diagnostic
            };
        }
        #[cfg(feature = "library-errors")]
        for cause in e.chain() {
            use aster_config::Error as Config;
            use aster_keystore::Error as Key;
            let (kind, details, source) = if let Some(error) = cause.downcast_ref::<Config>() {
                match error.root_cause() {
                    Config::NewerVersion(found) => (
                        ErrorKind::Usage,
                        Some(json!({
                            "code": "config_version_unsupported", "found": found, "supported": aster_config::VERSION
                        })),
                        None,
                    ),
                    Config::InvalidProfileName(_)
                    | Config::VersionNotInteger
                    | Config::NegativeVersion
                    | Config::ProfileNotTable(_)
                    | Config::Decode(_) => (ErrorKind::Usage, None, None),
                    Config::Io(source) => (ErrorKind::Failure, None, Some(source)),
                    _ => break,
                }
            } else if let Some(error) = cause.downcast_ref::<Key>() {
                match error.root_cause() {
                    Key::InvalidProfile(_) | Key::InvalidSeed | Key::InvalidBackend(_) => {
                        (ErrorKind::Usage, None, None)
                    }
                    Key::BackendUnavailable(_) => (ErrorKind::Unavailable, None, None),
                    Key::Io(source) => (ErrorKind::Failure, None, Some(source)),
                    #[cfg(windows)]
                    Key::InvalidPrivateState(_) => (ErrorKind::Denied, None, None),
                    _ => break,
                }
            } else {
                continue;
            };
            return Self {
                kind,
                details,
                io_source: source.map(copy_io_error).or(diagnostic.io_source),
                ..diagnostic
            };
        }
        diagnostic
    }
}

fn copy_io_error(source: &std::io::Error) -> std::sync::Arc<std::io::Error> {
    std::sync::Arc::new(match source.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code),
        None => std::io::Error::new(source.kind(), source.to_string()),
    })
}
