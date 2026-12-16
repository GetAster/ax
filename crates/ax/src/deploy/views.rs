//! Deployment reports and operator-facing failure hints.

use super::{Probe, Stages};
use aster_cli_kit::{Error, Report};
use serde::Serialize;
use serde_json::Value;

/// A human hint naming which stage booleans completed and which did not.
fn stage_summary(stages: &Value) -> String {
    if !stages.is_object() {
        return String::new();
    }
    let mut completed = Vec::new();
    let mut missing = Vec::new();
    for name in [
        "installation",
        "host_startup",
        "authenticated_connectivity",
        "authorization",
        "successful_execution",
    ] {
        if stages[name].as_bool() == Some(true) {
            completed.push(name);
        } else {
            missing.push(name);
        }
    }
    format!(
        "Completed stages: {}. Missing stages: {}.",
        if completed.is_empty() {
            "none".to_owned()
        } else {
            completed.join(", ")
        },
        if missing.is_empty() {
            "none".to_owned()
        } else {
            missing.join(", ")
        }
    )
}

#[derive(Serialize)]
pub(super) struct Deployment {
    pub(super) operation_id: Option<String>,
    pub(super) origin: Option<crate::origin::Origin>,
    pub(super) destination: String,
    pub(super) scope: String,
    pub(super) platform: Probe,
    pub(super) plan: bool,
    pub(super) artifact_available: bool,
    pub(super) version: Option<String>,
    pub(super) sha256: Option<String>,
    pub(super) installation: Option<Value>,
    pub(super) exec_ready: bool,
    pub(super) stages: Stages,
    pub(super) next_steps: Vec<String>,
    pub(super) runner: Option<Value>,
}

impl Report for Deployment {
    fn human(&self, _: aster_cli_kit::out::Styler) -> String {
        let mut lines = vec![
            format!("Host: {}", self.destination),
            format!("Install scope: {}", self.scope),
            format!(
                "Platform: {} / {} ({})",
                self.platform.os, self.platform.arch, self.platform.libc
            ),
        ];
        if let Some(id) = &self.operation_id {
            lines.push(format!("Operation: {id}"));
        }
        if self.plan {
            lines.push("Plan only: no remote files changed.".into());
        }
        if let Some(runner) = &self.runner {
            if runner["kind"] == "windows-host" {
                lines.push(format!(
                    "Runner: {} (native Windows job-object; target {}; account {})",
                    runner["name"].as_str().unwrap_or_default(),
                    runner["target"].as_str().unwrap_or_default(),
                    runner["account"].as_str().unwrap_or_default()
                ));
                lines.push(format!(
                    "Exec node: {}",
                    runner["node"].as_str().unwrap_or_default()
                ));
            } else {
                lines.push(format!(
                    "Runner: {} (account {}; cwd {})",
                    runner["name"].as_str().unwrap_or_default(),
                    runner["account"].as_str().unwrap_or_default(),
                    runner["default_cwd"].as_str().unwrap_or_default()
                ));
                lines.push(format!(
                    "Enrollment expiry (Unix seconds): runner={}, caller={}",
                    runner["enrollment_expires_at"], runner["caller_enrollment_expires_at"]
                ));
            }
        }
        if let Some(install) = &self.installation {
            lines.push(format!(
                "ax {}: {}",
                self.version.as_deref().unwrap_or_default(),
                if install["changed"] == true {
                    "installed"
                } else {
                    "already installed"
                }
            ));
            lines.push(format!(
                "Launcher: {}",
                install["launcher"].as_str().unwrap_or_default()
            ));
            if let Some(service) = install.get("service") {
                lines.push(format!(
                    "{}: registered={}, starts at {}={}",
                    service["unit"]
                        .as_str()
                        .unwrap_or(if self.platform.os == "macos" {
                            "dev.getaster.ax.host"
                        } else {
                            "ax.service"
                        }),
                    service["registered"],
                    if service["boot_scope"] == "user_login" || self.platform.os == "macos" {
                        "login"
                    } else {
                        "boot"
                    },
                    service["boot_enabled"]
                ));
                if let Some(errors) = service["errors"].as_array() {
                    for error in errors {
                        lines.push(format!("Service action needed: {error}"));
                    }
                }
                if let Some(reason) = service["reason"].as_str() {
                    lines.push(format!("Service action needed: {reason}"));
                }
                if let Some(message) = service["error"]["message"].as_str() {
                    lines.push(format!("Service action needed: {message}"));
                }
            }
            if let Some(backup) = install["backup"].as_str().filter(|s| !s.is_empty()) {
                lines.push(format!("Previous launcher backup: {backup}"));
            }
        } else if let Some(version) = &self.version {
            lines.push(format!(
                "Artifact: ax {version} (SHA-256 {})",
                self.sha256.as_deref().unwrap_or_default()
            ));
        }
        lines.push(
            if self.exec_ready {
                "Execution readiness: authenticated diagnostic passed."
            } else {
                "Execution readiness: not verified by this installer."
            }
            .into(),
        );
        lines.extend(self.next_steps.iter().map(|step| format!("Next: {step}")));
        lines.join("\n")
    }
}

/// The CLI hint for a failed deployment: the cause hint, the completed and
/// missing stage summary when the failure carries one, and the local operation
/// record. Split out so the exact wording is pinned by a test.
pub(super) fn deployment_failure_hint(error: &Error, operation: &str) -> String {
    let mut hint = error.to_json()["error"]["hint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if let Some(stages) = error.details().and_then(|details| details.get("stages")) {
        hint.push(' ');
        hint.push_str(&stage_summary(stages));
    }
    format!("{hint} Deployment operation {operation} recorded locally; inspect with ax deploy ls -a. The remote outcome may need reconciliation.")
        .trim()
        .to_owned()
}
