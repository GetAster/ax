//! The enrollment issuance service (`ax.enrollment.OwnerV1`): an in-process
//! Aster service, not a process role. Both the owner-side broker and the
//! deployed host service host it so that `ax enroll` issues reusable node
//! enrollment credentials under the owner's delegation chain; the credential
//! semantics live in Aster core. "Host" here means the component a process
//! hosts, not the host machine.
#[cfg(unix)]
pub(crate) const SERVICE: &str = "ax.enrollment.OwnerV1";
/// The invite profile an enrolled host is configured with and names on the
/// invites the owner creates.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const INVITE_PROFILE: &str = "agent";
/// How long the root's issuer delegation to a deployed runner lasts, whether
/// signed at deploy or when an invite needs a fresh one.
pub(crate) const DELEGATION_LIFETIME: u64 = 7 * 86_400;

pub(crate) mod wire;

// The invite service runs only where the runner serves it (Linux and
// macOS; the Windows host never does), and so do its tests.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use service::*;

/// How far before the signer's clock a runner delegation's validity
/// starts. The runner checks the chain at its own clock; without this an
/// owner clock even a second ahead makes the chain not yet valid there.
pub(crate) const CLOCK_ALLOWANCE: u64 = 300;

/// The issuer delegation the root grants a deployed runner: it may issue
/// persistent `aster.exec` enrollment leaves of at most a day, and nothing
/// else. Deploy signs it, and `ax enroll invite` signs the same grant again
/// when the runner's delegation does not cover a new invite; the runner
/// accepts a replacement only with this exact grant. Signed at the
/// signer's `now`, it is valid from [`CLOCK_ALLOWANCE`] before `now` until
/// [`DELEGATION_LIFETIME`] after it.
pub(crate) fn runner_delegation(
    root: &[u8; 32],
    audience: &str,
    subject: [u8; 32],
    now: u64,
) -> anyhow::Result<String> {
    use ax_runtime::sdk::delegation::{DelegationRequest, LinkKind, issue_delegation};
    let grant = serde_json::json!({"may_issue":["enrollment"],"audiences":[audience],"scopes":["aster.exec"],
        "tags":[],"attribute_keys":[],"max_child_lifetime":86400,"max_depth":0,"subjects":null,
        "operations":[],"mandatory":[],"may_register":true});
    Ok(issue_delegation(&DelegationRequest {
        kind: LinkKind::Delegation,
        signer: ax_runtime::sdk::SecretKey::from_bytes(*root),
        parent: None,
        subject,
        audience: ax_runtime::sdk::enrollment::Audience::One(audience.to_owned()),
        grant,
        issued_at: now.saturating_sub(CLOCK_ALLOWANCE),
        not_before: None,
        expires_at: now + DELEGATION_LIFETIME,
    })?
    .chain)
}
