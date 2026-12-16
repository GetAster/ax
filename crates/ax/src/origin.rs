//! Caller-reported provenance, stored locally and never used for authorization.
use aster_cli_kit::{Error, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Default, Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginArgs {
    /// Caller-reported agent harness name
    #[arg(long, global = true, env = "AX_HARNESS")]
    pub harness: Option<String>,
    /// Caller-reported harness version
    #[arg(long, global = true, env = "AX_HARNESS_VERSION")]
    pub harness_version: Option<String>,
    /// Caller-reported harness session or conversation ID
    #[arg(long = "harness-session", global = true, env = "AX_HARNESS_SESSION")]
    pub session_id: Option<String>,
    /// Absolute local workspace directory (defaults to submitting process cwd)
    #[arg(long = "local-workspace", global = true, env = "AX_LOCAL_WORKSPACE")]
    pub workspace: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Origin {
    pub harness: Option<String>,
    pub harness_version: Option<String>,
    pub session_id: Option<String>,
    pub workspace: PathBuf,
    pub integration: String,
}

impl OriginArgs {
    pub(crate) fn overlay(&self, call: Option<Self>) -> Self {
        let call = call.unwrap_or_default();
        Self {
            harness: call.harness.or_else(|| self.harness.clone()),
            harness_version: call
                .harness_version
                .or_else(|| self.harness_version.clone()),
            session_id: call.session_id.or_else(|| self.session_id.clone()),
            workspace: call.workspace.or_else(|| self.workspace.clone()),
        }
    }

    pub(crate) fn capture(&self, integration: &str) -> Result<Origin> {
        for value in [&self.harness, &self.harness_version, &self.session_id]
            .into_iter()
            .flatten()
        {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(Error::usage(
                    "origin labels must contain 1–256 bytes and no control characters",
                ));
            }
        }
        let workspace = self.workspace.clone().unwrap_or(std::env::current_dir()?);
        if !workspace.is_absolute() || !workspace.is_dir() {
            return Err(Error::usage(
                "local workspace must be an existing absolute directory",
            ));
        }
        Ok(Origin {
            harness: self.harness.clone(),
            harness_version: self.harness_version.clone(),
            session_id: self.session_id.clone(),
            workspace: workspace.canonicalize()?,
            integration: integration.into(),
        })
    }

    pub(crate) fn schema() -> serde_json::Value {
        serde_json::json!({"type": ["object", "null"], "description": "Optional caller-reported local provenance; never authorization. Per-call fields override MCP startup defaults.", "properties": {
            "harness": {"type": ["string", "null"], "minLength": 1, "maxLength": 256},
            "harness_version": {"type": ["string", "null"], "minLength": 1, "maxLength": 256},
            "session_id": {"type": ["string", "null"], "minLength": 1, "maxLength": 256},
            "workspace": {"type": ["string", "null"], "description": "Existing absolute directory on the client running ax; set per call when the agent changes workspace"}
        }, "additionalProperties": false})
    }
}
