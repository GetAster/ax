//! Interactive session discovery, the send picker and the CLI presentation
//! helpers. They compose the platform harness channel; a platform with no
//! endpoint reports its own diagnostic instead of half-working.

pub(crate) mod adapters;
pub(crate) mod agent_management;
mod arguments;
pub(crate) mod claude_permissions;
pub(crate) mod clear;
pub(crate) mod codex_permissions;
pub(crate) mod handlers;
pub(crate) mod harness_permissions;
pub(crate) mod interactive;
pub(crate) mod opencode_permissions;
mod picker;
mod presentation;
pub(crate) mod processing;
mod remote_helper;
// The reset itself is unix-only; on Windows the command still exists and
// reports the redeploy path (`ax undeploy ssh --purge`, then deploy) — the
// named follow-up. Kept on every platform so the legacy-config refusal's
// "run `ax messaging reset`" guidance resolves everywhere.
pub(crate) mod reset;
pub(crate) mod session_wait;

pub(crate) mod views;

pub(crate) use arguments::{AgentCommand, MessagesCommand, ReplyArgs, SendArgs};
pub(crate) use handlers::{agent, messages, owner_cancel, owner_status, reply, send};

mod contexts;
