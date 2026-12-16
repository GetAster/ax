//! Agent commands select a public mailbox identity from the workspace TOML file.
//!
//! All messaging v1 local commands run against the v1 host through the
//! account-authenticated Unix socket. The CLI never opens or writes the v1
//! store itself; durable enqueue, pickup, replies, status and cancellation are
//! host methods. The daemon's sender-side forwarder owns peer transfer and
//! directory exchange; the CLI only reports the retained state.

use super::{
    AgentCommand, MessagesCommand, ReplyArgs, SendArgs,
    views::{
        emit_inbox, event_view, fetch_text, hex_key, local_status_view, message_view, owner_output,
        print_local_status, watch_line,
    },
};
use crate::messaging::harness::{expand_home, visible};
use crate::messaging::keys::PublicKey;
use crate::messaging::local::{attach, call};
use crate::messaging::provisioning::Discovery;
use crate::messaging::selection::{self, Selection};
use crate::messaging::v1::local::{
    LocalDirection, LocalFetchPayload, LocalFetchRequest, LocalIdentity, LocalRequest,
    LocalRetryResult, LocalStatus, LocalWatchPage,
};
use crate::messaging::v1::message::{Author, Destination, Message};
use crate::messaging::v1::payloads::{CancelPayload, DispositionPayload, reply_digest};
use crate::messaging::v1::records::ReplyReference;
use crate::messaging::v1::rpc::{FetchedMessage, ReplyRequest, ReplyResult};
use crate::messaging::v1::signing::Signed;
use aster_cli_kit::{Ctx, Error, Result};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

pub(crate) fn workspace(path: Option<PathBuf>) -> Result<PathBuf> {
    let path = match path {
        Some(path) => expand_home(path).map_err(|e| Error::usage(format!("{e:#}")))?,
        None => std::env::current_dir()?,
    };
    Ok(std::fs::canonicalize(path)?)
}

pub(crate) fn ignore_selection(path: &std::path::Path) -> anyhow::Result<Option<&'static str>> {
    use std::{io::Write, process::Command};
    let git = |args: &[&str]| Command::new("git").current_dir(path).args(args).output();
    let tree = git(&["rev-parse", "--is-inside-work-tree"])?;
    if !tree.status.success() || tree.stdout != b"true\n" {
        return Ok(None);
    }
    let tracked = git(&["ls-files", "--error-unmatch", "--", "agent.ax.toml"])?;
    match tracked.status.code() {
        Some(0) => anyhow::bail!(
            "agent.ax.toml is already tracked by Git; remove it from the index with `git rm --cached -- agent.ax.toml`, then repeat setup"
        ),
        Some(1) => {}
        _ => anyhow::bail!("Git could not check whether agent.ax.toml is tracked"),
    }
    let ignored = git(&["check-ignore", "--quiet", "--", "agent.ax.toml"])?;
    match ignored.status.code() {
        Some(0) => return Ok(Some("Git: agent.ax.toml is already ignored")),
        Some(1) => {}
        _ => anyhow::bail!("Git could not check whether agent.ax.toml is ignored"),
    }
    let ignore_path = path.join(".gitignore");
    if let Ok(metadata) = std::fs::symlink_metadata(&ignore_path) {
        anyhow::ensure!(metadata.is_file(), ".gitignore must be a regular file");
    }
    // Append without replacing existing rules, and never follow a symlink.
    let mut file = append_regular_file(&ignore_path)?;
    if file.metadata()?.len() > 0 {
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last != *b"\n" {
            file.write_all(b"\n")?;
        }
    }
    file.write_all(b"/agent.ax.toml\n")?;
    Ok(Some("Git: added /agent.ax.toml to .gitignore"))
}

/// Open a workspace file for appending, refusing a symlink. `.gitignore` is
/// not private state, so this only requires a regular non-reparse file.
fn append_regular_file(path: &std::path::Path) -> anyhow::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            ".gitignore must be a regular file"
        );
        Ok(file)
    }
    #[cfg(windows)]
    {
        crate::platform::windows::open_regular_append(path)
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            ".gitignore must be a regular file"
        );
        Ok(file)
    }
}

pub(crate) fn key_path(ctx: &Ctx, agent: PublicKey) -> PathBuf {
    ctx.home
        .join("agent-keys")
        .join(format!("{}.key", hex::encode(agent.0)))
}

pub(crate) fn key(ctx: &Ctx, author: Author) -> Result<ed25519_dalek::SigningKey> {
    let key = match author {
        Author::Root(_) => {
            let profile = crate::profile_keys::profile_name(ctx)?;
            let secret = aster_keystore::KeyStore::open(&ctx.home)?
                .get(&profile)?
                .ok_or_else(|| Error::usage("owner root private key unavailable"))?;
            ed25519_dalek::SigningKey::from_bytes(secret.as_bytes())
        }
        Author::Agent(agent) => {
            let secret = zeroize::Zeroizing::new(crate::files::read_bounded(
                &key_path(ctx, agent),
                128,
                true,
            )?);
            let bytes: [u8; 32] = hex::decode(std::str::from_utf8(&secret)?.trim())?
                .try_into()
                .map_err(|_| Error::usage("invalid agent key"))?;
            ed25519_dalek::SigningKey::from_bytes(&bytes)
        }
    };
    if PublicKey(key.verifying_key().to_bytes()) != author.key() {
        return Err(Error::usage("original author private key does not match"));
    }
    Ok(key)
}

/// Locate and authenticate the local messaging discovery record, then
/// return the endpoint (Unix socket path; Windows derives its pipe name
/// from the same configured path and the install's pipe secret). On an
/// owner machine this starts the owner's service when it is not running.
pub(crate) async fn endpoint(ctx: &Ctx) -> Result<crate::messaging::local::Endpoint> {
    resolve_endpoint(ctx, true).await
}

/// [`endpoint`] that never starts a service. `ax messages fetch` and `ax
/// reply` use it: a harness may run exactly those two commands outside its
/// sandbox, so they must not be able to start a long-running process.
pub(crate) async fn endpoint_without_starting(
    ctx: &Ctx,
) -> Result<crate::messaging::local::Endpoint> {
    resolve_endpoint(ctx, false).await
}

async fn resolve_endpoint(ctx: &Ctx, start: bool) -> Result<crate::messaging::local::Endpoint> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    let owner = ctx
        .home
        .join("messaging")
        .join(profile)
        .join("discovery.json");
    let explicit = std::env::var_os("AX_MESSAGING_DISCOVERY").map(PathBuf::from);
    // A system-wide discovery file and a per-user `~/.config` fallback are
    // Unix deploy conventions. The Windows owner path is the profile
    // discovery written by `ax admin setup`; an explicit override is
    // always honoured.
    #[cfg(unix)]
    let path = {
        let user = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(".config/ax/messaging.json");
        if let Some(path) = explicit {
            path
        } else if user.exists() {
            user
        } else if std::path::Path::new("/etc/ax-messaging.json").exists() {
            "/etc/ax-messaging.json".into()
        } else {
            owner.clone()
        }
    };
    #[cfg(windows)]
    let path = explicit.unwrap_or_else(|| owner.clone());
    #[cfg(not(any(unix, windows)))]
    let path = explicit.unwrap_or_else(|| owner.clone());
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| Error::usage("local messaging service is not configured; deploy this host or run ax admin setup on the owner machine"))?;
    if !metadata.is_file() {
        return Err(Error::usage("untrusted messaging discovery file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (metadata.uid() != 0 && metadata.uid() != crate::platform::euid())
            || metadata.mode() & 0o022 != 0
        {
            return Err(Error::usage("untrusted messaging discovery file"));
        }
    }
    // Windows verifies the DACL/owner on the opened handle; the discovery
    // record is written with the private state policy by `ax admin setup`.
    let discovery: Discovery = serde_json::from_slice(
        &crate::files::read_bounded(&path, 65536, cfg!(windows)).map_err(|error| {
            Error::usage(format!("untrusted messaging discovery file: {error}"))
        })?,
    )?;
    discovery.ensure_supported_version()?;
    let current = crate::platform::principal::PlatformPrincipal::current()?;
    if !discovery.registration_principal.admits(&current) {
        return Err(Error::usage(
            "messaging discovery does not authorize this account",
        ));
    }
    // A Unix version 1 record names a working socket and stays readable.
    // On Windows the same record can only name the guessable pre-secret
    // pipe, so it fails closed instead of serving a squattable endpoint.
    #[cfg(windows)]
    let pipe_secret = {
        if discovery.version < crate::messaging::provisioning::DISCOVERY_VERSION {
            return Err(Error::usage(
                "the messaging discovery record predates the protected local pipe format: re-run `ax admin setup` on an owner-managed machine, or redeploy this host (deploy-managed hosts refuse local setup)",
            ));
        }
        Some(discovery.pipe_secret_bytes()?.to_vec())
    };
    #[cfg(not(windows))]
    let pipe_secret = None;
    let endpoint =
        crate::messaging::local::Endpoint::new(discovery.registration_socket.clone(), pipe_secret);
    if path == owner && start {
        #[cfg(unix)]
        crate::broker_client::ensure_messaging(ctx).await?;
        #[cfg(windows)]
        crate::runner_service::windows::ensure(ctx).await?;
    }
    let identity = match call(&endpoint, LocalRequest::Identity).await {
        Err(error)
            if path == owner && !start && error.kind() == aster_cli_kit::ErrorKind::Unavailable =>
        {
            return Err(error.with_hint(
                "`ax messages fetch` and `ax reply` never start the ax service; run any other ax command (for example `ax admin status`) or start ax, then repeat this command",
            ));
        }
        result => result?,
    };
    let identity: LocalIdentity = serde_json::from_value(identity)?;
    if identity.root != discovery.root || identity.node != discovery.node {
        return Err(Error::usage(
            "messaging service identity differs from discovery",
        ));
    }
    Ok(endpoint)
}

pub(crate) async fn identity(socket: &crate::messaging::local::Endpoint) -> Result<LocalIdentity> {
    Ok(serde_json::from_value(
        call(socket, LocalRequest::Identity).await?,
    )?)
}

/// A generic `--session` attachment is defined only for an owner-registered
/// local executable adapter. The built-in adapters own their session
/// discovery, so a built-in harness is rejected here before any mailbox
/// state changes. An unknown or undetected harness stays the host's
/// decision (`a generic session attachment requires a local executable
/// adapter`), because the CLI cannot know the registered adapter set.
pub(super) fn validate_setup_session(harness: &str, session: Option<&str>) -> Result<()> {
    let Some(session) = session else {
        return Ok(());
    };
    if session.is_empty() || session.chars().any(char::is_control) {
        return Err(Error::usage(
            "--session requires a non-empty session id without control characters",
        ));
    }
    if matches!(harness, "claude" | "codex") {
        return Err(Error::usage(
            "a generic session attachment requires a local executable adapter; Claude Code and Codex sessions are detected automatically, so omit --session",
        ));
    }
    Ok(())
}

pub(crate) async fn agent(ctx: &Ctx, command: AgentCommand) -> Result<()> {
    if let AgentCommand::Sessions {
        host,
        harness,
        context,
    } = command
    {
        return crate::messaging_cli::interactive::sessions(
            ctx,
            host.as_deref(),
            harness.as_deref(),
            context.as_deref(),
        )
        .await;
    }
    if let AgentCommand::Contexts { command } = command {
        return super::contexts::run(ctx, command);
    }
    if let AgentCommand::Adapters { command } = command {
        return crate::messaging_cli::adapters::run(ctx, command);
    }
    let (name, path, harness, session, takeover) = match command {
        AgentCommand::Setup {
            name,
            workspace,
            harness,
            session,
            takeover,
        } => (name, workspace, harness, session, takeover),
        other => return crate::messaging_cli::agent_management::run(ctx, other).await,
    };
    let path = workspace(path)?;
    let harness = crate::messaging::selection::harness(harness.as_deref())?;
    // Reject an impossible setup before touching the host, the selection
    // file or the registration.
    validate_setup_session(&harness, session.as_deref())?;
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let selection_path = path.join(crate::messaging::selection::FILE);
    let _lock = crate::messaging_cli::agent_management::lock(ctx)?;
    let selected = crate::messaging_cli::agent_management::select_for_setup(
        ctx,
        &socket,
        &path,
        name.as_deref(),
        &harness,
        identity.root,
        identity.node,
    )
    .await?;
    // Persist public selection before registration so an interrupted setup
    // repeats with the same private key and registration assignment.
    crate::messaging::selection::save(&selected)?;
    let registered: Value = call(
        &socket,
        LocalRequest::Register {
            agent: selected.agent,
            name: selected.name.clone(),
            workspace: path.clone(),
            harness: selected.harness.clone(),
        },
    )
    .await?;
    let mut warnings = Vec::new();
    let ignored = match ignore_selection(&path) {
        Ok(result) => result,
        Err(error) => {
            warnings.push(format!(
                "agent registered, but Git exclusion needs attention: {}",
                visible(&error.to_string())
            ));
            None
        }
    };
    let attached = attach(
        &socket,
        &selected,
        session.as_deref(),
        takeover,
        // The setup process runs inside the calling harness session, so
        // its environment carries that session's configuration root. The
        // long-running host never inherits or guesses it.
        crate::messaging::harness::DiscoveryContext::for_harness(&selected.harness),
    )
    .await?;
    // Run inside a harness session, setup records the program that session
    // runs, so a later launch starts the same harness. Outside a session
    // nothing is recorded and an earlier record stays.
    let launcher = match crate::messaging::harness::launcher::detect(&selected.harness).await {
        None => None,
        Some(Ok(launcher)) => Some(
            match call(
                &socket,
                LocalRequest::RecordLauncher {
                    agent: selected.agent,
                    workspace: path.clone(),
                    launcher: launcher.clone(),
                },
            )
            .await
            {
                Ok(_) => json!({"state":"recorded","path":launcher}),
                Err(error) => json!({
                    "state":"not_recorded",
                    "path":launcher,
                    "reason":format!("the ax service did not record it: {error}"),
                }),
            },
        ),
        Some(Err(reason)) => Some(json!({"state":"not_recorded","reason":reason})),
    };
    // A Claude or Codex agent's session is notified of its mail whether
    // or not launching is enabled, so setup allows the fetch and reply
    // commands the notices name, as `ax admin processing enable` does.
    let permissions = crate::messaging_cli::harness_permissions::HarnessPermissions::ensure_for(
        &selected.harness,
        &path,
    );
    // The registered harness gets the ax skill of this version; a skip or
    // an error is reported and never fails setup.
    let skill = crate::messaging::harness::skill::place(
        &crate::messaging::v1::adapters::AdapterEnvironment::from_env(),
        Some(selected.harness.as_str()),
    );
    let session = serde_json::to_value(&attached)?;
    if ctx.structured() {
        let mut value = json!({"agent":hex_key(selected.agent),"name":registered["name"],"workspace":path,"selection":selection_path,"pending_ids":session["pending_ids"],"session":session,"warnings":warnings});
        permissions.insert_into(&mut value)?;
        value["skill"] = serde_json::to_value(&skill)?;
        if let Some(launcher) = launcher {
            value["launcher"] = launcher;
        }
        return ctx.emit_value(&value);
    }
    for warning in &warnings {
        eprintln!("Warning: {warning}");
    }
    ctx.print(&format!(
        "Registered agent: {}\nWorkspace: {}",
        visible(&selected.name),
        visible(&path.display().to_string())
    ))?;
    if let Some(message) = ignored {
        ctx.print(message)?;
    }
    ctx.print(&attached.description())?;
    // A saved session whose last refresh could not inspect every
    // discovery context stays visible after setup, matching
    // `ax agent list`.
    for diagnostic in &attached.diagnostics {
        ctx.print(&format!("  Diagnostic: {}", visible(diagnostic)))?;
    }
    if let Some(permissions) = permissions.description() {
        ctx.print(&permissions)?;
    }
    for outcome in &skill {
        ctx.print(&outcome.description())?;
    }
    if let Some(launcher) = &launcher {
        let path = launcher["path"].as_str().map(visible);
        ctx.print(&match (launcher["state"].as_str(), path) {
            (Some("recorded"), Some(path)) => {
                format!("Launcher: {path} (recorded for supervised launches)")
            }
            _ => format!(
                "Launcher: not recorded ({}); the owner can name one with `ax admin processing enable {} --executable PATH`",
                visible(launcher["reason"].as_str().unwrap_or_default()),
                visible(&selected.name)
            ),
        })?;
    }
    for id in &attached.pending_ids {
        ctx.print(&format!(
            "Pending message: {id} — ax messages fetch {id} --agent {}",
            visible(&selected.name)
        ))?;
    }
    Ok(())
}

pub(crate) async fn send(ctx: &Ctx, args: SendArgs, admin: bool) -> Result<()> {
    let special = args.destination_workspace.is_some()
        || args.host.is_some()
        || args.session.is_some()
        || args.harness.is_some()
        || args.message.is_some();
    if admin && args.agent.is_some() {
        return Err(Error::usage(
            "ax admin send uses the owner identity; --from belongs to ax send",
        ));
    }
    if special || (args.recipient.is_none() && args.text.is_none()) {
        return crate::messaging_cli::interactive::run(ctx, args, admin).await;
    }
    let recipient = args
        .recipient
        .as_deref()
        .ok_or_else(|| Error::usage("send requires RECIPIENT and TEXT"))?;
    if args.text.is_none() {
        return Err(Error::usage("send requires RECIPIENT and TEXT"));
    }
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let destination = match recipient.split_once('/') {
        Some((host, name)) => {
            let node = resolve_host_node(ctx, &identity, host)?;
            if node == identity.node {
                local_destination(&socket, identity.node, name).await?
            } else {
                remote_destination(&socket, &identity, node, host, name).await?
            }
        }
        None => local_destination(&socket, identity.node, recipient).await?,
    };
    let receipt = send_to(ctx, args, admin, destination, None).await?;
    let status: LocalStatus = serde_json::from_value(receipt)?;
    if ctx.structured() {
        ctx.emit_value(&local_status_view(&status)?)
    } else {
        print_local_status(ctx, &status)
    }
}

/// Resolve the `HOST` half of `HOST/AGENT` to a node ID.
///
/// `localhost` (ASCII case-insensitive) is this node; a full node ID is
/// accepted on every platform (the same form `ax exec` accepts);
/// otherwise the saved profile address book resolves a name saved with
/// `ax exec alias NAME NODE_ID`. An unknown name fails closed with a typed
/// not-found error rather than being guessed.
pub(crate) fn resolve_host_node(
    ctx: &Ctx,
    identity: &LocalIdentity,
    host: &str,
) -> Result<PublicKey> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(identity.node);
    }
    if let Some(node) = parse_node_id(host) {
        return Ok(node);
    }
    match crate::exec::resolve_node(ctx, host) {
        Ok(node) => parse_node_id(&node).ok_or_else(|| {
            Error::new(
                aster_cli_kit::ErrorKind::Failure,
                format!("saved node `{host}` has an invalid node ID"),
            )
        }),
        Err(error) if error.kind() == aster_cli_kit::ErrorKind::NotFound => Err(unknown_host(host)),
        Err(error) => Err(error),
    }
}

/// Parse a full Aster node ID into the messaging public-key form accepted
/// on every platform.
fn parse_node_id(text: &str) -> Option<PublicKey> {
    crate::messaging::keys::PublicKey::from_hex(text)
        .ok()
        .map(|key| PublicKey(key.to_bytes()))
}

fn unknown_host(host: &str) -> Error {
    Error::not_found(format!("unknown host `{host}`"))
        .with_hint("pass a node ID, or save a name with `ax exec alias NAME NODE_ID`")
}

/// Build the exact remote mailbox destination for one peer-addressed send.
///
/// The name is resolved from the destination node's replicated public
/// directory (the existing peer page exchange). It is never resolved from a
/// local registration, a process-local cache, or a name guessed from the
/// key, and every failure path is typed: unknown host and unknown/removed
/// mailbox are `NotFound`, an unreplicated directory is `Unavailable`, and
/// duplicate names are a usage error. Nothing is signed or retained when
/// resolution fails.
pub(crate) async fn remote_destination(
    socket: &crate::messaging::local::Endpoint,
    identity: &LocalIdentity,
    node: PublicKey,
    host: &str,
    name: &str,
) -> Result<Destination> {
    // The running host reports whether it composed an outbound peer
    // transport. A host without one fails before resolution; the socket
    // account alone never makes a remote destination addressable.
    if !identity.peer_transport {
        return Err(Error::new(
            aster_cli_kit::ErrorKind::Unavailable,
            format!(
                "remote send to `{}` cannot leave this host: {}",
                visible(host),
                crate::messaging::v1::forward::NO_PEER_TRANSPORT
            ),
        ));
    }
    let resolution: crate::messaging::v1::local::RemoteMailbox = serde_json::from_value(
        call(
            socket,
            LocalRequest::RemoteMailbox {
                node,
                name: name.into(),
            },
        )
        .await?,
    )?;
    destination_from_remote(host, node, name, resolution)
}

/// Map one directory resolution to the exact signed destination or a
/// typed failure. Split from the socket call so the fail-closed contract is
/// unit-testable without a running host.
pub(crate) fn destination_from_remote(
    host: &str,
    node: PublicKey,
    name: &str,
    resolution: crate::messaging::v1::local::RemoteMailbox,
) -> Result<Destination> {
    use crate::messaging::v1::local::RemoteMailbox;
    match resolution {
        RemoteMailbox::Current { mailbox } => Ok(Destination::Mailbox {
            node,
            agent: mailbox,
        }),
        RemoteMailbox::Removed => Err(Error::not_found(format!(
            "mailbox `{}` on host `{}` was removed; removal is terminal",
            visible(name),
            visible(host)
        ))),
        RemoteMailbox::Unknown => Err(Error::not_found(format!(
            "unknown agent `{}` on host `{}`; the destination directory has no such mailbox",
            visible(name),
            visible(host)
        ))),
        RemoteMailbox::NotReceived => Err(Error::new(
            aster_cli_kit::ErrorKind::Unavailable,
            format!(
                "no mailbox directory entries for host `{}` are available; the destination has published no mailboxes, so `{}` cannot be resolved",
                visible(host),
                visible(name)
            ),
        )),
        RemoteMailbox::Ambiguous { mailboxes } => Err(Error::usage(format!(
            "several mailboxes on host `{}` are named `{}` ({}); the destination must resolve the duplicate first",
            visible(host),
            visible(name),
            mailboxes.len()
        ))),
        RemoteMailbox::Unreachable { reason } => Err(Error::new(
            aster_cli_kit::ErrorKind::Unavailable,
            format!(
                "could not read the mailbox directory of host `{}`: {}",
                visible(host),
                reason
            ),
        )),
    }
}

pub(crate) async fn local_destination(
    socket: &crate::messaging::local::Endpoint,
    node: PublicKey,
    name: &str,
) -> Result<Destination> {
    let local: crate::messaging::v1::local::LocalAgent =
        serde_json::from_value(call(socket, LocalRequest::Resolve { name: name.into() }).await?)?;
    if local.node != node {
        return Err(Error::usage("local agent belongs to another node"));
    }
    Ok(Destination::Mailbox {
        node,
        agent: local.agent,
    })
}

pub(crate) async fn reply(ctx: &Ctx, args: ReplyArgs) -> Result<()> {
    let socket = endpoint_without_starting(ctx).await?;
    let identity = identity(&socket).await?;
    let selected = select_mailbox(
        &socket,
        &identity,
        &args.id,
        args.workspace,
        args.agent.as_deref(),
        selection::Role::ReplyFrom,
    )
    .await?;
    if selected.root != identity.root || selected.node != identity.node {
        return Err(Error::usage("sender belongs to another local node"));
    }
    // Replies route to the mailbox identity's attached session. Refuse a
    // mailbox attached to a different live session before the fetch below
    // records pickup. A session a supervised attempt launched is not that
    // session until its run succeeds; it names the attempt instead, and
    // the attempt-scoped fetch below is the ownership check: the host
    // accepts it only for the mailbox's active attempt holding this
    // message, and records nothing otherwise.
    if args.attempt.is_none() {
        selection::ensure_session_owned(&socket, &selected).await?;
    }
    let signing = key(ctx, Author::Agent(selected.agent))?;
    let mailbox = Destination::Mailbox {
        node: identity.node,
        agent: selected.agent,
    };
    // Replying is a recipient action; this also records pickup.
    let request = LocalFetchRequest::sign(
        &LocalFetchPayload {
            message_id: args.id.clone(),
            recipient: mailbox,
            target_node: identity.node,
        },
        &signing,
    )
    .map_err(|error| Error::usage(error.to_string()))?;
    let request = match args.attempt {
        Some(attempt_id) => LocalRequest::FetchAttempt {
            request,
            attempt_id,
        },
        None => LocalRequest::Fetch { request },
    };
    let fetched: FetchedMessage = serde_json::from_value(call(&socket, request).await?)?;
    let original: Message = serde_json::from_slice(fetched.message.payload_bytes())?;
    if original.destination != mailbox {
        return Err(Error::usage(
            "message is not addressed to the selected mailbox",
        ));
    }
    let reply = Message::outgoing(
        Author::Agent(selected.agent),
        identity.node,
        original.reply_destination,
        &args.text,
        identity.now_ms,
        Some(&original),
    )
    .map_err(|error| Error::usage(error.to_string()))?;
    let signed_reply =
        Signed::sign(&reply, &signing).map_err(|error| Error::usage(error.to_string()))?;
    let disposition = DispositionPayload {
        message_id: original.id,
        operation_id: new_message_id(),
        recipient: original.destination,
        kind: crate::messaging::v1::records::DispositionKind::Final,
        reason: None,
        reply: Some(ReplyReference {
            message_id: reply.id.clone(),
            digest: reply_digest(&signed_reply).map_err(|error| Error::usage(error.to_string()))?,
        }),
    };
    let signed_disposition =
        Signed::sign(&disposition, &signing).map_err(|error| Error::usage(error.to_string()))?;
    let result: ReplyResult = serde_json::from_value(
        call(
            &socket,
            LocalRequest::Reply {
                request: ReplyRequest {
                    disposition: signed_disposition,
                    reply: Some(signed_reply),
                },
            },
        )
        .await?,
    )?;
    if ctx.structured() {
        ctx.emit_value(&serde_json::to_value(&result)?)
    } else {
        let disposition = serde_json::to_value(result.disposition)?;
        ctx.print(&format!(
            "Reply committed.\nMessage ID: {}\nOperation ID: {}\nDisposition: {}\nReply ID: {}",
            result.message_id,
            result.operation_id,
            disposition.as_str().unwrap_or_default(),
            result.reply_id.as_deref().unwrap_or("none")
        ))
    }
}

/// The mailbox that fetches or replies to message `id`. With neither
/// `--workspace` nor a mailbox flag, it is the mailbox on this host the
/// message was delivered to, from any directory; otherwise the flags
/// select from the workspace selection as `ax messages inbox` does, and
/// the host refuses a mailbox the message is not addressed to.
async fn select_mailbox(
    socket: &crate::messaging::local::Endpoint,
    identity: &LocalIdentity,
    id: &str,
    path: Option<PathBuf>,
    agent: Option<&str>,
    role: selection::Role,
) -> Result<Selection> {
    if path.is_none() && agent.is_none() {
        return selection::select_for_message(socket, id, identity.node).await;
    }
    let path = workspace(path)?;
    selection::select(socket, &path, agent, role).await
}

pub(crate) async fn send_to(
    ctx: &Ctx,
    args: SendArgs,
    admin: bool,
    destination: Destination,
    parent: Option<Message>,
) -> Result<Value> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let source = sender(ctx, &socket, &args, false, admin).await?;
    enqueue(
        ctx,
        &socket,
        &identity,
        &source,
        destination,
        args.text,
        parent,
    )
    .await
}

/// Build, sign and durably enqueue one outgoing message through the host.
/// The CLI never writes the store directly.
pub(crate) async fn enqueue(
    ctx: &Ctx,
    socket: &crate::messaging::local::Endpoint,
    identity: &LocalIdentity,
    source: &Source,
    destination: Destination,
    text: Option<String>,
    parent: Option<Message>,
) -> Result<Value> {
    let text = text.ok_or_else(|| Error::usage("message text missing"))?;
    let message = Message::outgoing(
        source.author(),
        identity.node,
        destination,
        &text,
        identity.now_ms,
        parent.as_ref(),
    )
    .map_err(|error| Error::usage(error.to_string()))?;
    let signing = key(ctx, source.author())?;
    let signed =
        Signed::sign(&message, &signing).map_err(|error| Error::usage(error.to_string()))?;
    let status = call(socket, LocalRequest::Enqueue { envelope: signed }).await?;
    // Structured callers read the completed `LocalStatus` from stdout; a
    // progress line on stderr would be interleaved when a harness merges
    // the streams (`2>&1`) and would precede the JSON.
    if !ctx.structured() {
        eprintln!("message_id: {}", message.id);
    }
    Ok(status)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Source {
    Owner { root: PublicKey, node: PublicKey },
    Agent { selection: Selection },
}

impl Source {
    pub(crate) fn author(&self) -> Author {
        match self {
            Self::Owner { root, .. } => Author::Root(*root),
            Self::Agent { selection } => Author::Agent(selection.agent),
        }
    }
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn description(&self) -> String {
        match self {
            Self::Owner { .. } => "Sending as owner (no reply mailbox)".into(),
            Self::Agent { selection } => {
                format!("Sending as agent {}", visible(&selection.name))
            }
        }
    }
}

pub(crate) async fn sender(
    ctx: &Ctx,
    socket: &crate::messaging::local::Endpoint,
    args: &SendArgs,
    interactive: bool,
    admin: bool,
) -> Result<Source> {
    #[cfg(not(unix))]
    let _ = interactive;
    if admin {
        let identity = identity(socket).await?;
        key(ctx, Author::Root(identity.root))?;
        return Ok(Source::Owner {
            root: identity.root,
            node: identity.node,
        });
    }
    let path = workspace(args.workspace.clone())?;
    let selected = match selection::select(
        socket,
        &path,
        args.agent.as_deref(),
        selection::Role::SendFrom,
    )
    .await
    {
        Ok(selected) => selected,
        #[cfg(unix)]
        Err(error) if interactive && args.agent.is_none() && selection::is_ambiguous(&error) => {
            let entries = selection::read(&path)?;
            let Some(index) = crate::messaging_cli::interactive::choose(
                "Send as",
                entries.iter().map(|e| visible(&e.name)).collect(),
            )?
            else {
                return Err(Error::usage("send cancelled"));
            };
            entries
                .into_iter()
                .nth(index)
                .ok_or_else(|| Error::usage("invalid sender selection"))?
        }
        Err(error) => return Err(error),
    };
    let identity = identity(socket).await?;
    if selected.root != identity.root || selected.node != identity.node {
        return Err(Error::usage("sender belongs to another local node"));
    }
    // The mailbox's attached session is where replies to it are routed.
    // Sending as a mailbox attached to a different live session would
    // hand the reply to another conversation, so refuse it before signing
    // or enqueueing. Owner sends return above and are not affected.
    selection::ensure_session_owned(socket, &selected).await?;
    call(
        socket,
        LocalRequest::CheckRegistration {
            agent: selected.agent,
            workspace: selected.workspace.clone(),
        },
    )
    .await?;
    key(ctx, Author::Agent(selected.agent))?;
    Ok(Source::Agent {
        selection: selected,
    })
}

pub(crate) fn new_message_id() -> String {
    ulid::Ulid::new().to_string()
}

pub(crate) fn terminal_local_state(status: &LocalStatus) -> bool {
    status.is_terminal_for_owner()
}

pub(crate) async fn owner_status(ctx: &Ctx, id: Option<String>, all: bool) -> Result<()> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let value = match id {
        Some(id) => call(&socket, LocalRequest::Status { id }).await?,
        None => {
            let mut value = call(
                &socket,
                LocalRequest::List {
                    author: Author::Root(identity.root),
                },
            )
            .await?;
            // The default listing is the outstanding set; `--all` adds
            // terminal records. A row this client cannot parse is kept
            // rather than hidden.
            if !all && let Some(rows) = value.as_array_mut() {
                rows.retain(
                    |row| match serde_json::from_value::<LocalStatus>(row.clone()) {
                        Ok(status) => !terminal_local_state(&status),
                        Err(_) => true,
                    },
                );
            }
            value
        }
    };
    owner_output(ctx, value)
}

pub(crate) async fn owner_cancel(ctx: &Ctx, id: String) -> Result<()> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let status: LocalStatus =
        serde_json::from_value(call(&socket, LocalRequest::Status { id: id.clone() }).await?)?;
    if status.author != Author::Root(identity.root) {
        return Err(Error::usage(
            "only an owner-authored message can be cancelled",
        ));
    }
    let target_node = match status.direction {
        LocalDirection::Incoming => identity.node,
        LocalDirection::Outgoing => status.destination.node(),
    };
    let cancel = CancelPayload {
        message_id: status.message_id.clone(),
        conversation_id: status.conversation_id.clone(),
        actor: status.author,
        origin_node: status.origin_node,
        destination: status.destination,
        target_node,
        reason: None,
    };
    let signed = Signed::sign(&cancel, &key(ctx, Author::Root(identity.root))?)
        .map_err(|error| Error::usage(error.to_string()))?;
    let value = call(&socket, LocalRequest::Cancel { request: signed }).await?;
    owner_output(ctx, value)
}

/// Who wrote a fetched message, as its `From:` line names them: `owner`,
/// or the sending agent on its host. The v1 wire carries no sender name;
/// the agent is named by its registration on this host or its descriptor
/// in the replicated directory, else by the key-derived name the
/// structured view uses. Another host is named by the name saved for it
/// with `ax exec alias`, else by its node ID prefix. Pickup is already
/// recorded, so a failed lookup falls back instead of failing the fetch.
async fn sender_label(
    ctx: &Ctx,
    socket: &crate::messaging::local::Endpoint,
    identity: &LocalIdentity,
    message: &Message,
) -> String {
    let Author::Agent(agent) = message.author else {
        return "owner".into();
    };
    let node = message.origin_node;
    let name = match call(socket, LocalRequest::MailboxName { node, agent }).await {
        Ok(value) => serde_json::from_value::<Option<String>>(value)
            .ok()
            .flatten(),
        Err(_) => None,
    }
    .unwrap_or_else(|| format!("agent-{}", &hex::encode(agent.0)[..12]));
    let host = if node == identity.node {
        "this host".to_owned()
    } else {
        crate::exec::saved_node_name(ctx, crate::messaging::keys::PublicKey::from_bytes(node.0))
            .unwrap_or_else(|| format!("node {}", &hex::encode(node.0)[..12]))
    };
    format!("{} on {}", visible(&name), visible(&host))
}

/// Validate the optional workspace/agent selection shared by the
/// id-keyed `status` and `retry` commands. The local request stays
/// id-keyed; this only keeps the flag surface uniform with `fetch`, works
/// from any directory, and refuses a selection owned by another node.
async fn resolve_status_selection(
    socket: &crate::messaging::local::Endpoint,
    path: Option<PathBuf>,
    agent: Option<&str>,
) -> Result<()> {
    if path.is_none() && agent.is_none() {
        return Ok(());
    }
    let path = workspace(path)?;
    let selected = selection::select(socket, &path, agent, selection::Role::Mailbox).await?;
    let identity = identity(socket).await?;
    if selected.root != identity.root || selected.node != identity.node {
        return Err(Error::usage("selection belongs to another local node"));
    }
    Ok(())
}

pub(crate) async fn messages(ctx: &Ctx, command: MessagesCommand) -> Result<()> {
    let socket = match command {
        MessagesCommand::Fetch { .. } => endpoint_without_starting(ctx).await?,
        _ => endpoint(ctx).await?,
    };
    match command {
        MessagesCommand::Fetch {
            id,
            workspace: path,
            agent,
            attempt,
        } => {
            let identity = identity(&socket).await?;
            let selected = select_mailbox(
                &socket,
                &identity,
                &id,
                path,
                agent.as_deref(),
                selection::Role::Mailbox,
            )
            .await?;
            let signing = key(ctx, Author::Agent(selected.agent))?;
            let request = LocalFetchRequest::sign(
                &LocalFetchPayload {
                    message_id: id,
                    recipient: Destination::Mailbox {
                        node: identity.node,
                        agent: selected.agent,
                    },
                    target_node: identity.node,
                },
                &signing,
            )
            .map_err(|error| Error::usage(error.to_string()))?;
            let request = match attempt {
                Some(attempt_id) => LocalRequest::FetchAttempt {
                    request,
                    attempt_id,
                },
                None => LocalRequest::Fetch { request },
            };
            let fetched: FetchedMessage = serde_json::from_value(call(&socket, request).await?)?;
            let view = message_view(&fetched)?;
            if ctx.structured() {
                return ctx.emit_value(&view);
            }
            let message: Message = serde_json::from_slice(fetched.message.payload_bytes())?;
            let from = sender_label(ctx, &socket, &identity, &message).await;
            ctx.print(&fetch_text(&view, &from))
        }
        MessagesCommand::Inbox {
            workspace: path,
            agent,
        } => {
            let path = workspace(path)?;
            let selected =
                selection::select(&socket, &path, agent.as_deref(), selection::Role::Mailbox)
                    .await?;
            let messages: Vec<FetchedMessage> = serde_json::from_value(
                call(
                    &socket,
                    LocalRequest::Inbox {
                        agent: selected.agent,
                        workspace: selected.workspace.clone(),
                    },
                )
                .await?,
            )?;
            let views = messages
                .iter()
                .map(message_view)
                .collect::<Result<Vec<_>>>()?;
            emit_inbox(ctx, views)
        }
        MessagesCommand::Status {
            id,
            workspace: path,
            agent,
        } => {
            resolve_status_selection(&socket, path, agent.as_deref()).await?;
            let value = call(&socket, LocalRequest::Status { id }).await?;
            let status: LocalStatus = serde_json::from_value(value)?;
            if ctx.structured() {
                return ctx.emit_value(&local_status_view(&status)?);
            }
            print_local_status(ctx, &status)
        }
        MessagesCommand::Retry {
            id,
            workspace: path,
            agent,
        } => retry(ctx, id, path, agent).await,
        MessagesCommand::Watch {
            id,
            cursor,
            workspace: path,
            agent,
        } => watch(ctx, &socket, id, cursor, path, agent).await,
    }
}

/// How long `ax messages watch` waits between durable-log reads. There is
/// no per-commit local hint for watch consumers: the host's existing wake
/// notifications are scheduler/forwarder permits, not a broadcast of every
/// event commit. The cursor is always resumed from the store, so a missed
/// poll can never lose an event; the interval only bounds latency.
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The local principal whose events carry one message's lifecycle:
/// the destination for an incoming message, the author for an outgoing
/// one. The owner is `None`; a mailbox is its agent key.
pub(super) fn message_watch_agent(status: &LocalStatus) -> Option<PublicKey> {
    match status.direction {
        LocalDirection::Incoming => match status.destination {
            Destination::Owner { .. } => None,
            Destination::Mailbox { agent, .. } => Some(agent),
        },
        LocalDirection::Outgoing => match status.author {
            Author::Root(_) => None,
            Author::Agent(agent) => Some(agent),
        },
    }
}

/// Watch one principal-scoped event stream, tailing by default.
///
/// This is the same durable log the host commits every state change to.
/// Each iteration drains what is readable, then waits; Ctrl-C ends the
/// loop without a daemon call that could change state. A cursor behind the
/// retained boundary prints one explicit gap naming the snapshot boundary
/// and continues from it — it never pretends continuity.
async fn watch(
    ctx: &Ctx,
    socket: &crate::messaging::local::Endpoint,
    id: Option<String>,
    cursor: Option<u64>,
    path: Option<PathBuf>,
    agent: Option<String>,
) -> Result<()> {
    let scope = match (path, agent) {
        (None, None) => match &id {
            Some(id) => {
                // Convenience for `ax messages watch ID`: derive the
                // message's own local lifecycle principal. A machine
                // caller names the scope explicitly in the local request.
                let status: LocalStatus = serde_json::from_value(
                    call(socket, LocalRequest::Status { id: id.clone() }).await?,
                )?;
                message_watch_agent(&status)
            }
            None => None,
        },
        (path, agent) => {
            let path = workspace(path)?;
            let selected =
                selection::select(socket, &path, agent.as_deref(), selection::Role::Mailbox)
                    .await?;
            Some(selected.agent)
        }
    };
    let mut after = cursor;
    loop {
        let page: LocalWatchPage = serde_json::from_value(
            call(
                socket,
                LocalRequest::Watch {
                    id: id.clone(),
                    agent: scope,
                    after_cursor: after,
                },
            )
            .await?,
        )?;
        if page.gap {
            let requested = after.unwrap_or(page.minimum_retained_cursor);
            if ctx.structured() {
                ctx.print(
                    &json!({
                        "gap": true,
                        "requested_cursor": requested,
                        "minimum_retained_cursor": page.minimum_retained_cursor,
                        "next_cursor": page.next_cursor,
                    })
                    .to_string(),
                )?;
            } else {
                ctx.print(&format!(
                    "Gap: events at or before sequence {} are no longer retained; requested cursor {requested}; continuing from the snapshot boundary at sequence {}.",
                    page.minimum_retained_cursor, page.minimum_retained_cursor
                ))?;
            }
        }
        for event in &page.events {
            if ctx.structured() {
                // One JSON object per line with the same facts as the
                // human line (the complete committed event), with public
                // keys rendered as hex strings.
                ctx.print(&serde_json::to_string(&event_view(event)?)?)?;
            } else {
                ctx.print(&watch_line(event))?;
            }
        }
        after = Some(page.next_cursor);
        if page.more {
            continue;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(WATCH_POLL_INTERVAL) => {}
        }
    }
    Ok(())
}

/// `ax messages retry` rechecks the retained message and wakes the
/// forwarder. It never builds a new envelope: the exact retained bytes are
/// the only thing a peer transfer may submit.
pub(crate) async fn retry(
    ctx: &Ctx,
    id: String,
    path: Option<PathBuf>,
    agent: Option<String>,
) -> Result<()> {
    let socket = endpoint(ctx).await?;
    resolve_status_selection(&socket, path, agent.as_deref()).await?;
    let result: LocalRetryResult =
        serde_json::from_value(call(&socket, LocalRequest::Retry { id }).await?)?;
    if ctx.structured() {
        // Keep the retry result shape (`status` + `outcome`) and render the
        // nested status keys as hex.
        let mut value = serde_json::to_value(&result)?;
        value["status"] = local_status_view(&result.status)?;
        return ctx.emit_value(&value);
    }
    print_local_status(ctx, &result.status)?;
    match result.outcome {
        crate::messaging::v1::local::LocalRetryOutcome::LocalDelivery => Ok(()),
        crate::messaging::v1::local::LocalRetryOutcome::ForwardingDeferred => {
            ctx.print("The message stays queued for the sender-side peer forwarder; check `ax messages status ID` for acceptance.")
        }
        crate::messaging::v1::local::LocalRetryOutcome::CancellationRetained => {
            ctx.print("The message's cancellation was never acknowledged and its envelope is not re-sent; check `ax messages status ID` for acceptance.")
        }
    }
}
