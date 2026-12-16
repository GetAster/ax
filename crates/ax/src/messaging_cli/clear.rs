//! `ax admin clear`: the owner's whole-mailbox clear of stale queued mail.
//!
//! The addressing and authority mirror `ax admin send` exactly: a local agent
//! name resolves on this machine, `HOST/AGENT` names a mailbox on a deployed
//! host, and no destination opens the same host/session picker. The owner
//! identity is required — the request is signed with the profile's root key,
//! the same authority `ax admin processing` uses.
//!
//! The sweep runs where the mailbox lives. On this machine the signed owner
//! request goes to the local messaging endpoint; for a deployed host the
//! hidden `ax internal clear-facts` / `clear-submit` helpers run over Exec on
//! the host (the processing controls' pattern) and submit the request to the
//! host's own endpoint. The host signs every `Cleared` disposition with the
//! mailbox's own key, so a deployed host must hold the mailbox's agent keys.

use crate::messaging::harness::visible;
use crate::messaging::keys::PublicKey;
use crate::messaging::local::{Endpoint, call};
use crate::messaging::v1::local::{
    ClearReceipt, LocalOwnerOperation, LocalOwnerPayload, LocalOwnerRequest, LocalRequest,
};
use crate::messaging::v1::message::Author;
use crate::messaging::v1::records::MailboxKey;
use crate::messaging_cli::{
    handlers::{endpoint, identity, key, resolve_host_node},
    views::hex_key,
};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// What the owner needs from a host before it can sign a clear request for
/// one of its mailboxes. Unsigned: the owner checks the root and node itself.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClearFacts {
    root: PublicKey,
    node: PublicKey,
    agent: PublicKey,
}

/// Where a request is answered: this machine's endpoint, or a deployed host
/// reached over Exec.
enum Host {
    Local(Endpoint),
    Remote { node: String },
}

impl Host {
    async fn facts(&self, ctx: &Ctx, agent: &str) -> Result<ClearFacts> {
        match self {
            Self::Local(endpoint) => host_facts(endpoint, agent).await,
            Self::Remote { node } => {
                remote(ctx, node, &["internal", "clear-facts", agent], None).await
            }
        }
    }

    async fn submit(&self, ctx: &Ctx, request: LocalOwnerRequest) -> Result<Value> {
        match self {
            Self::Local(endpoint) => call(endpoint, LocalRequest::ClearMailbox { request }).await,
            Self::Remote { node } => {
                remote(
                    ctx,
                    node,
                    &["internal", "clear-submit"],
                    Some(serde_json::to_vec(&request)?),
                )
                .await
            }
        }
    }
}

/// Run one hidden helper with the host's own `ax` and parse its JSON output.
/// The bare name resolves on the job's PATH, which starts with the deployed
/// launcher's directory.
async fn remote<T: serde::de::DeserializeOwned>(
    ctx: &Ctx,
    node: &str,
    args: &[&str],
    stdin: Option<Vec<u8>>,
) -> Result<T> {
    super::remote_helper::run(ctx, node, args, stdin, "the host's ax predates the owner clear command; run `ax update` on the host or redeploy it").await
}

/// Host side: the unsigned facts for one local agent name.
pub(crate) async fn host_facts(endpoint: &Endpoint, name: &str) -> Result<ClearFacts> {
    let identity = identity(endpoint).await?;
    let local: crate::messaging::v1::local::LocalAgent =
        serde_json::from_value(call(endpoint, LocalRequest::Resolve { name: name.into() }).await?)?;
    if local.node != identity.node {
        return Err(Error::usage("local agent belongs to another node"));
    }
    Ok(ClearFacts {
        root: identity.root,
        node: identity.node,
        agent: local.agent,
    })
}

/// Host side: submit one signed owner clear request to the local messaging
/// endpoint. The host authenticates it again; a request that does not even
/// carry a valid owner signature is refused here.
pub(crate) async fn host_submit(endpoint: &Endpoint, request: LocalOwnerRequest) -> Result<Value> {
    let payload = request
        .authenticate()
        .map_err(|error| Error::usage(format!("refused owner request: {error}")))?;
    let LocalOwnerOperation::ClearMailbox { .. } = payload.operation else {
        return Err(Error::usage("owner request is not a clear-mailbox request"));
    };
    call(endpoint, LocalRequest::ClearMailbox { request }).await
}

/// `ax internal clear-facts AGENT`.
pub(crate) async fn internal_facts(ctx: &Ctx, agent: &str) -> Result<()> {
    let endpoint = endpoint(ctx).await?;
    ctx.emit_value(&serde_json::to_value(host_facts(&endpoint, agent).await?)?)
}

/// `ax internal clear-submit`: one signed owner request as JSON on stdin.
pub(crate) async fn internal_submit(ctx: &Ctx) -> Result<()> {
    use std::io::Read;
    const LIMIT: u64 = 1 << 20;
    let mut bytes = Vec::new();
    std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(Error::usage("owner request exceeds the size limit"));
    }
    let request: LocalOwnerRequest = serde_json::from_slice(&bytes)
        .map_err(|error| Error::usage(format!("refused owner request: {error}")))?;
    let endpoint = endpoint(ctx).await?;
    ctx.emit_value(&host_submit(&endpoint, request).await?)
}

/// The owner command, for this machine or `HOST/AGENT`. No destination opens
/// the same picker `ax admin send` opens; everything else reuses admin
/// send's exact resolution.
pub(crate) async fn run(ctx: &Ctx, recipient: Option<&str>) -> Result<()> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let (host, mailbox, name) = match recipient {
        None => {
            let Some((mailbox, name)) =
                crate::messaging_cli::interactive::pick_local_mailbox(ctx).await?
            else {
                return ctx.print("Clear cancelled");
            };
            if mailbox.node != identity.node {
                return Err(Error::usage("the picker selected another node's mailbox"));
            }
            (Host::Local(socket), mailbox, name)
        }
        Some(recipient) => match recipient.split_once('/') {
            Some((host, name)) => {
                let node = resolve_host_node(ctx, &identity, host)?;
                if node == identity.node {
                    let destination =
                        crate::messaging_cli::handlers::local_destination(&socket, node, name)
                            .await?;
                    let mailbox = match destination {
                        crate::messaging::v1::message::Destination::Mailbox { node, agent } => {
                            MailboxKey { node, agent }
                        }
                        _ => return Err(Error::usage("the owner clear targets an agent mailbox")),
                    };
                    (Host::Local(socket), mailbox, name.to_owned())
                } else {
                    let destination = crate::messaging_cli::handlers::remote_destination(
                        &socket, &identity, node, host, name,
                    )
                    .await?;
                    let mailbox = match destination {
                        crate::messaging::v1::message::Destination::Mailbox { node, agent } => {
                            MailboxKey { node, agent }
                        }
                        _ => return Err(Error::usage("the owner clear targets an agent mailbox")),
                    };
                    (
                        Host::Remote {
                            node: hex_key(node),
                        },
                        mailbox,
                        name.to_owned(),
                    )
                }
            }
            None => {
                let destination = crate::messaging_cli::handlers::local_destination(
                    &socket,
                    identity.node,
                    recipient,
                )
                .await?;
                let mailbox = match destination {
                    crate::messaging::v1::message::Destination::Mailbox { node, agent } => {
                        MailboxKey { node, agent }
                    }
                    _ => return Err(Error::usage("the owner clear targets an agent mailbox")),
                };
                (Host::Local(socket), mailbox, recipient.to_owned())
            }
        },
    };
    let facts = host.facts(ctx, &name).await?;
    // Sign only for the host the owner named, trusting this owner's root.
    if facts.root != identity.root {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "`{}` trusts another owner root ({}); this profile will not sign for it",
                visible(&name),
                hex_key(facts.root)
            ),
        ));
    }
    if facts.node != mailbox.node {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "the host answered as node {}, not {}; refusing to sign",
                hex_key(facts.node),
                hex_key(mailbox.node)
            ),
        ));
    }
    // Clearing is an owner decision, signed by the owner root key. A deployed
    // host never holds that key, so say where the command belongs instead of
    // reporting a missing key.
    let signing = key(ctx, Author::Root(identity.root)).map_err(|error| {
        Error::usage(format!(
            "{error}: clearing a mailbox is controlled by the owner, and this machine does not hold the owner key"
        ))
        .with_hint("run `ax admin clear … HOST/AGENT` on the owner machine")
    })?;
    let request = LocalOwnerRequest::sign(
        &LocalOwnerPayload {
            root: facts.root,
            node: facts.node,
            operation: LocalOwnerOperation::ClearMailbox { mailbox },
        },
        &signing,
    )
    .map_err(|error| Error::usage(error.to_string()))?;
    let receipt: ClearReceipt = serde_json::from_value(host.submit(ctx, request).await?)?;
    emit(ctx, &name, &receipt)
}

fn emit(ctx: &Ctx, recipient: &str, receipt: &ClearReceipt) -> Result<()> {
    if ctx.structured() {
        let mut value = serde_json::to_value(receipt)?;
        value["mailbox"] = json!({
            "kind": "mailbox",
            "name": recipient,
        });
        return ctx.emit_value(&value);
    }
    ctx.print(&format!(
        "Cleared {} message(s) from {} (operation {})",
        receipt.cleared.len(),
        visible(recipient),
        receipt.operation_id
    ))
}
