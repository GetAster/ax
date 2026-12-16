//! Intersection of effective Exec authority and the owner-installed local ceiling.
//! The service selects a root grant or verified credential scopes.

use crate::contract::{DEFAULT_OUTPUT_BYTES, ExecErrorCodeV1, ExecErrorV1, ExecRequestV1};
use crate::policy::{ExecGrantV1, ExecOperationV1, GrantStatusV1};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Host-installed limits applied to every Exec grant on this target.
pub struct LocalCeilingV1 {
    /// Version of the local ceiling record.
    pub version: u32,
    /// Target to which these limits apply.
    pub target_id: String,
    /// Local execution account selected by this ceiling.
    pub account_alias: String,
    /// Profile resolved when the caller omits one.
    pub default_profile: String,
    /// Profiles that can be enabled by a grant.
    pub enabled_profiles: BTreeSet<String>,
    /// Operations that can be enabled by a grant.
    pub enabled_operations: BTreeSet<ExecOperationV1>,
    /// Configured working-directory scope. Open execution requires the unrestricted root.
    pub cwd_roots: Vec<PathBuf>,
    /// Zero means no execution deadline ceiling.
    pub max_timeout_ms: u64,
    /// Largest capture budget allowed by the owner.
    pub max_output_bytes: u64,
    /// Caller identities explicitly refused by the owner.
    pub denied_callers: BTreeSet<String>,
    /// Allow verified admission scopes only when no root Exec policy exists.
    /// Existing host configurations keep root-grant-only authorization.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credential_scopes: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Resolved job settings after intersecting the grant with the local ceiling.
pub struct AuthorizedSubmit {
    /// Execution profile permitted by both authorities.
    pub profile: String,
    /// Absolute working directory selected for the job.
    pub cwd: PathBuf,
    /// Effective execution deadline in milliseconds, when limited.
    pub timeout_ms: Option<u64>,
    /// Effective retained-output budget in bytes.
    pub output_limit_bytes: u64,
    /// Alias of the required local execution account.
    pub account_alias: String,
}

fn denied(message: &'static str) -> ExecErrorV1 {
    ExecErrorV1 {
        code: ExecErrorCodeV1::PermissionDenied,
        safe_message: message.into(),
        request_id: None,
        job_id: None,
        retryable: false,
        retry_after_ms: None,
    }
}

/// Zero is the on-wire representation of an unlimited owner/grant ceiling.
pub fn effective_timeout_limit(left: u64, right: u64) -> u64 {
    match (left, right) {
        (0, value) | (value, 0) => value,
        _ => left.min(right),
    }
}

impl LocalCeilingV1 {
    /// Resolve and authorize an Exec submission against the caller’s current grant.
    pub fn authorize_submit(
        &self,
        caller_id: &str,
        grant: &ExecGrantV1,
        request: &ExecRequestV1,
    ) -> Result<AuthorizedSubmit, ExecErrorV1> {
        request.validate()?;
        let profile = request.profile.as_deref().unwrap_or(&self.default_profile);
        let maximum = effective_timeout_limit(self.max_timeout_ms, grant.max_timeout_ms);
        let timeout_ms = request
            .execution_timeout_ms
            .or((maximum != 0).then_some(maximum));
        let output_limit_bytes = request.output_limit_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES);
        if self.version != 1
            || request.target_id != self.target_id
            || grant.target != self.target_id
            || grant.caller != caller_id
            || grant.status != GrantStatusV1::Active
            || grant.account_alias != self.account_alias
            || self.denied_callers.contains(caller_id)
            || !self.enabled_operations.contains(&ExecOperationV1::Submit)
            || !grant.operations.contains(&ExecOperationV1::Submit)
            || !self.enabled_profiles.contains(profile)
            || !grant.profiles.iter().any(|allowed| allowed == profile)
            || timeout_ms.is_some_and(|value| maximum != 0 && value > maximum)
            || output_limit_bytes > self.max_output_bytes
            || output_limit_bytes > grant.max_output_bytes
        {
            return Err(denied(
                "Exec submission is outside the active grant or local ceiling",
            ));
        }
        // Open execution uses the selected account's OS permissions. Refuse old
        // directory-restricted policies rather than silently broadening them.
        if profile != "open"
            || self.cwd_roots != [PathBuf::from("/")]
            || grant.cwd_roots != ["/".to_string()]
        {
            return Err(denied(
                "open requires unrestricted cwd policy; migrate restricted grants explicitly",
            ));
        }
        let cwd = PathBuf::from(&request.cwd);
        if !cwd.is_absolute() {
            return Err(ExecErrorV1::invalid("working directory must be absolute"));
        }
        Ok(AuthorizedSubmit {
            profile: profile.into(),
            cwd,
            timeout_ms,
            output_limit_bytes,
            account_alias: self.account_alias.clone(),
        })
    }
}
