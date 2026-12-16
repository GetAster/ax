//! Exec broker protocol values and client-side error classification.

pub(crate) mod aliases;
pub(crate) mod connection;
use aster_cli_kit::{Error, Result};
pub(crate) use aster_exec::unix_millis as now_ms;
use aster_exec_client::{ExecErrorCodeV1, ExecErrorV1};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The method name of a local broker Exec call. The wire form is the plain
/// snake_case string this type serializes to; the enum exists so broker
/// dispatch and the retry allowlists are structural instead of string
/// comparisons. Unknown and `workspace_*` method names stay representable, so
/// the request is accepted on the wire exactly as before it was typed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub(crate) enum Method {
    Targets,
    Capabilities,
    Submit,
    Status,
    Output,
    Cancel,
    Watch,
    Connection,
    AdoptRunner,
    /// `ax enroll invite`: the runner's `invite` method with a `v: 2`
    /// request. A broker from before it rejects the name before any runner
    /// call, so a new CLI never creates a legacy ticket through it.
    OwnerInviteV2,
    /// A `workspace_*` operation. The retryable subset is structural; the
    /// remaining workspace methods stay dynamic strings.
    Workspace(WorkspaceMethod),
    /// A method name this binary does not know. It is carried verbatim and
    /// rejected by dispatch, exactly as before the method was typed.
    Other(String),
}

/// The `workspace_*` subset of [`Method`]. The names a broken connection may
/// retry are variants; every other workspace method is carried as a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorkspaceMethod {
    Status,
    Plan,
    Wait,
    PullSourcePlan,
    PullPublish,
    PullValidate,
    PullRetire,
    Other(String),
}

impl From<String> for Method {
    fn from(name: String) -> Self {
        match name.as_str() {
            "targets" => Method::Targets,
            "capabilities" => Method::Capabilities,
            "submit" => Method::Submit,
            "status" => Method::Status,
            "output" => Method::Output,
            "cancel" => Method::Cancel,
            "watch" => Method::Watch,
            "connection" => Method::Connection,
            "adopt_runner" => Method::AdoptRunner,
            "owner_invite_v2" => Method::OwnerInviteV2,
            "workspace_status" => Method::Workspace(WorkspaceMethod::Status),
            "workspace_plan" => Method::Workspace(WorkspaceMethod::Plan),
            "workspace_wait" => Method::Workspace(WorkspaceMethod::Wait),
            "workspace_pull_source_plan" => Method::Workspace(WorkspaceMethod::PullSourcePlan),
            "workspace_pull_publish" => Method::Workspace(WorkspaceMethod::PullPublish),
            "workspace_pull_validate" => Method::Workspace(WorkspaceMethod::PullValidate),
            "workspace_pull_retire" => Method::Workspace(WorkspaceMethod::PullRetire),
            _ if name.starts_with("workspace_") => Method::Workspace(WorkspaceMethod::Other(name)),
            _ => Method::Other(name),
        }
    }
}

impl From<&str> for Method {
    fn from(name: &str) -> Self {
        Method::from(name.to_owned())
    }
}

impl From<Method> for String {
    fn from(method: Method) -> Self {
        match method {
            Method::Targets => "targets".into(),
            Method::Capabilities => "capabilities".into(),
            Method::Submit => "submit".into(),
            Method::Status => "status".into(),
            Method::Output => "output".into(),
            Method::Cancel => "cancel".into(),
            Method::Watch => "watch".into(),
            Method::Connection => "connection".into(),
            Method::AdoptRunner => "adopt_runner".into(),
            Method::OwnerInviteV2 => "owner_invite_v2".into(),
            Method::Workspace(workspace) => workspace.into_full_name(),
            Method::Other(name) => name,
        }
    }
}

impl Method {
    /// The method name after the `workspace_` prefix, for workspace methods.
    #[cfg(all(unix, feature = "workspace-transfer"))]
    pub(crate) fn workspace_name(&self) -> Option<&str> {
        match self {
            Method::Workspace(workspace) => Some(workspace.name()),
            _ => None,
        }
    }

    /// Whether a failed workspace call may be retried on a fresh connection.
    #[cfg(all(unix, feature = "workspace-transfer"))]
    pub(super) fn retryable_workspace(&self) -> bool {
        matches!(
            self,
            Method::Workspace(
                WorkspaceMethod::Status
                    | WorkspaceMethod::Plan
                    | WorkspaceMethod::Wait
                    | WorkspaceMethod::PullSourcePlan
                    | WorkspaceMethod::PullPublish
                    | WorkspaceMethod::PullValidate
                    | WorkspaceMethod::PullRetire
            )
        )
    }

    /// Whether a failed dispatch may be retried on a fresh connection: only
    /// reads whose pooled connection may have broken.
    #[cfg(unix)]
    pub(super) fn retryable_read(&self) -> bool {
        matches!(
            self,
            Method::Targets
                | Method::Capabilities
                | Method::Status
                | Method::Output
                | Method::Watch
        )
    }
}

impl WorkspaceMethod {
    /// The method name after the `workspace_` prefix.
    #[cfg(all(unix, feature = "workspace-transfer"))]
    fn name(&self) -> &str {
        match self {
            WorkspaceMethod::Status => "status",
            WorkspaceMethod::Plan => "plan",
            WorkspaceMethod::Wait => "wait",
            WorkspaceMethod::PullSourcePlan => "pull_source_plan",
            WorkspaceMethod::PullPublish => "pull_publish",
            WorkspaceMethod::PullValidate => "pull_validate",
            WorkspaceMethod::PullRetire => "pull_retire",
            WorkspaceMethod::Other(name) => name.trim_start_matches("workspace_"),
        }
    }

    /// The full wire name, with the `workspace_` prefix.
    fn into_full_name(self) -> String {
        match self {
            WorkspaceMethod::Status => "workspace_status".into(),
            WorkspaceMethod::Plan => "workspace_plan".into(),
            WorkspaceMethod::Wait => "workspace_wait".into(),
            WorkspaceMethod::PullSourcePlan => "workspace_pull_source_plan".into(),
            WorkspaceMethod::PullPublish => "workspace_pull_publish".into(),
            WorkspaceMethod::PullValidate => "workspace_pull_validate".into(),
            WorkspaceMethod::PullRetire => "workspace_pull_retire".into(),
            WorkspaceMethod::Other(name) => name,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invocation {
    pub node: String,
    pub method: Method,
    pub request: Value,
}
pub(crate) fn invocation(
    node: String,
    method: impl Into<Method>,
    request: impl Serialize,
) -> Result<Invocation> {
    Ok(Invocation {
        node,
        method: method.into(),
        request: serde_json::to_value(request)?,
    })
}

pub(crate) fn identity(value: &str) -> Result<[u8; 32]> {
    aster_exec::policy::parse_node_id(value)
        .ok_or_else(|| Error::usage("identity must be 64 lowercase hex characters"))
}
/// Merge one identifier into structured error details. Object details gain the
/// key; a non-object value (including `null`) is preserved under `details`
/// beside the identifier rather than discarded; absent details become just the
/// identifier. Both the exec and workspace failure paths share this shape.
pub(crate) fn error_detail_with_id(error: Error, key: &str, id: &str) -> Error {
    let mut details = match error.details().cloned() {
        Some(Value::Object(object)) => Value::Object(object),
        Some(other) => json!({ "details": other }),
        None => json!({}),
    };
    if let Some(object) = details.as_object_mut() {
        object.insert(key.to_owned(), json!(id));
    }
    error.with_details(details)
}

pub(crate) fn retry_delay(error: &Error, initial: bool) -> Option<std::time::Duration> {
    let exec = error
        .details()
        .and_then(|value| value.get("exec"))
        .and_then(|value| serde_json::from_value::<ExecErrorV1>(value.clone()).ok());
    let Some(exec) = exec else {
        return (error.kind() == aster_cli_kit::ErrorKind::Unavailable)
            .then(|| std::time::Duration::from_millis(250));
    };
    let transient = exec.retryable
        && matches!(
            exec.code,
            ExecErrorCodeV1::SupervisorUnavailable
                | ExecErrorCodeV1::TargetUnavailable
                | ExecErrorCodeV1::PolicyUnavailable
                | ExecErrorCodeV1::ResourceExhausted
                | ExecErrorCodeV1::AuditUnavailable
                | ExecErrorCodeV1::BackendFailure
                | ExecErrorCodeV1::DeadlineExceeded
                | ExecErrorCodeV1::Unauthenticated
        );
    transient.then(|| {
        // A short-lived supervisor can be handing off its retained state.
        let default_ms = if initial && exec.code == ExecErrorCodeV1::SupervisorUnavailable {
            10
        } else {
            100
        };
        std::time::Duration::from_millis(exec.retry_after_ms.unwrap_or(default_ms).clamp(10, 1000))
    })
}

#[cfg(unix)]
pub(crate) fn client_error(error: aster_exec_client::Error) -> Error {
    use aster_cli_kit::ErrorKind;
    let kind = match &error {
        error if error.is_unavailable() => ErrorKind::Unavailable,
        aster_exec_client::Error::Status(status) if matches!(status.code, 7 | 16) => {
            ErrorKind::Denied
        }
        aster_exec_client::Error::Exec(e) => match e.code {
            ExecErrorCodeV1::Unauthenticated | ExecErrorCodeV1::PermissionDenied => {
                ErrorKind::Denied
            }
            ExecErrorCodeV1::JobNotFound => ErrorKind::NotFound,
            ExecErrorCodeV1::InvalidArgument => ErrorKind::Usage,
            _ => ErrorKind::Failure,
        },
        _ => ErrorKind::Failure,
    };
    let mapped = Error::new(kind, error.to_string());
    match error {
        aster_exec_client::Error::Exec(error) => mapped.with_details(json!({"exec":error})),
        _ => mapped,
    }
}
