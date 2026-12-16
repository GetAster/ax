use super::*;

/// The enrollment handshake with the runner at `address`, within `budget`.
/// Every failure is reported as unreachable, as before the SDK: the library's
/// own handshake timeout (about 10 s) and an unreachable address are an
/// `Error::Connection`, an admission refusal is the library's decision.
pub(super) async fn enroll(
    node: &ax_runtime::sdk::Node,
    address: &ax_runtime::sdk::NodeAddr,
    budget: Duration,
) -> Result<()> {
    match tokio::time::timeout(budget, node.enroll(address)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(failure(
            "aster_enrollment",
            Error::new(
                ErrorKind::Unavailable,
                format!("Aster enrollment with the runner failed: {error}"),
            ),
        )),
        Err(_) => Err(failure(
            "aster_enrollment",
            Error::new(
                ErrorKind::Unavailable,
                "Aster enrollment with the runner timed out",
            ),
        )),
    }
}

pub(super) fn failure(stage: &str, error: Error) -> Error {
    failure_details(stage, None, error)
}

/// A staged failure that also reports how far the deployment got, so a caller
/// can distinguish "installed only" from "authorized but the diagnostic
/// failed" without parsing the message. The Windows owner-side adapter is the
/// only user; a Windows owner never reaches it (the deployment is refused
/// before provisioning).
#[cfg(unix)]
pub(super) fn failure_with_stages(stage: &str, stages: super::Stages, error: Error) -> Error {
    failure_details(stage, Some(stages), error)
}

fn failure_details(stage: &str, stages: Option<super::Stages>, error: Error) -> Error {
    let hint = if error.kind() == ErrorKind::Usage {
        "Check CLI/daemon compatibility; restart the local broker with ax exec daemon restart after an upgrade."
    } else if error.kind() == ErrorKind::Denied {
        "Check the runner's trust configuration and the caller's Exec authorization."
    } else {
        "SSH reachability does not imply Aster reachability. Check UDP/firewall rules, relay access, runner logs and trust configuration."
    };
    let mut details = json!({"stage":stage,"ssh_succeeded":true,"installed":true,"exec_ready":false,"cause":error.to_json()["error"]});
    if let Some(stages) = stages {
        details["stages"] = serde_json::to_value(stages).unwrap_or(serde_json::Value::Null);
    }
    Error::new(
        error.kind(),
        format!("SSH installation succeeded, but {}", error.message()),
    )
    .with_hint(hint)
    .with_details(details)
}

pub(super) fn after_install(error: Error) -> Error {
    if error.details().is_some_and(|v| v.get("stage").is_some()) {
        return error;
    }
    let details = json!({"stage":"runner_provisioning","ssh_succeeded":true,"installed":true,"exec_ready":false});
    let mut details = details;
    if let Some(previous) = error.details() {
        details["cause_details"] = previous.clone();
    }
    error.with_details(details)
}
