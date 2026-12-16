<!-- status: [lab] -->
# Troubleshooting

Each entry below is headed by the message ax prints or the symptom you see, so you can search this page for the text in front of you. The entry gives the cause and what to do, and links to the guide that covers the subject in depth.

## Registering a mailbox

### `this Codex thread runs in DIR, not in WORKSPACE`

The full message names both directories:

```text
this Codex thread runs in /work/other, not in /work/project; a Codex thread attaches only to a mailbox whose workspace is the directory the thread runs in
```

`ax agent setup --workspace` named a directory other than the one the Codex session was started in. ax found the session's thread in Codex's shared daemon, but the daemon reports it running in the first directory the message names.

Start a Codex session in the workspace you intended and run setup there. To keep the session you have, run setup again with `--workspace` set to the directory the message names. If a mailbox with that name is already registered for the other directory, setup refuses with ``agent `NAME` is already registered at PATH``. Move it with `ax agent move NAME --workspace PATH`, then repeat setup in the Codex session. See [Register an agent's mailbox](guides/messaging-mailboxes.md#register-an-agents-mailbox).

<!-- src: crates/ax-messaging/src/messaging/harness/unix.rs (codex_thread_in); crates/ax/src/messaging_cli/agent_management.rs (already registered refusal) -->

### `current Codex thread is not addressable through the shared daemon in this workspace`

Setup attaches a Codex session through Codex's shared daemon, using the thread ID Codex exports to the session as `CODEX_THREAD_ID`. ax lists only threads that the daemon has loaded, and of those only threads it can deliver a notice to. This message means the session's thread was not among them. A loaded thread is left out when:

- it is ephemeral
- it is not accepting direct input
- its active turn is waiting for an approval or for the user to answer a question
- it reports a system error

A thread that is waiting on an approval or a question becomes addressable once the prompt is answered, so answer it and run setup again. A thread that runs in an isolated Codex app-server, outside the shared daemon, is never listed. Run setup directly in an interactive Codex session that the shared daemon serves, from the workspace the session was started in.

<!-- src: crates/ax-messaging/src/messaging/harness/unix.rs (codex_thread_in; codex_sessions_into lists thread/loaded/list; CodexRpc::thread: notLoaded, systemError, ephemeral, canAcceptDirectInput, waitingOnApproval, waitingOnUserInput); crates/ax-messaging/src/messaging/selection.rs (CODEX_THREAD_ID); docs/harness-integration.md (isolated app-server instances are not supported) -->
<!-- verify: which Codex session kinds (TUI, codex exec, desktop app) are served by the shared daemon on the current Codex release -->

### `Codex shared daemon is not running`

ax asked Codex for its shared daemon's status with `codex app-server daemon version`, and Codex did not report the daemon as running. For a registered context, ax asks with that context's `CODEX_HOME`. Start the daemon with `codex app-server daemon start`, start a new Codex session, and run setup in it.

<!-- src: crates/ax-messaging/src/messaging/harness/unix.rs (codex_sessions_into: `app-server daemon version`, status == "running") -->
<!-- verify: a TUI session started before the daemon was started becomes loaded in the daemon after a restart of the session -->

### `access to the ax host service socket at PATH was denied`

The harness sandbox refused the command's connection to the ax socket. This happens on the first `ax agent setup` inside Codex, which runs before setup has written the Codex rules that let ax commands reach the socket. Approve that one command yourself: in the Codex session, open `/permissions`, choose "Ask for approval", run setup again and approve it. See [The first setup inside Codex](guides/messaging-permissions.md#the-first-setup-inside-codex).

<!-- src: crates/ax-messaging/src/messaging/local/unix.rs (unreachable: PermissionDenied) -->

### Setup attached the wrong session, or no session

`ax agent setup` attaches whichever session runs the command. When a subagent, a helper script or another terminal runs it, the mailbox is attached to that process or to nothing. Run setup directly in the agent's own Claude Code or Codex session, from the shell tool of that session, then check the result with `ax agent list`. Repeating setup keeps the mailbox identity and its messages. See [Register an agent's mailbox](guides/messaging-mailboxes.md#register-an-agents-mailbox).

<!-- src: docs/guides/messaging-mailboxes.md (Register an agent's mailbox); skills/ax/SKILL.md (setup binds whichever session executes it) -->

### `Another session is already attached`

The full message names the mailbox and both sessions:

```text
Another session is already attached: agent `assistant` is bound to claude session SESSION_ID, not the requesting session SESSION_ID; use another --name or repeat `ax agent setup --takeover` to replace it
```

The mailbox is attached to another session that still answers, and setup never detaches a reachable session silently. If the other session should keep the mailbox, register this session under a different `--name`. To move the mailbox to this session, repeat setup in it with `--takeover`. The agent's identity does not change.

A saved session that no longer answers does not cause this refusal, and setup replaces it without `--takeover`. Setup also refuses with ``Agent `NAME` has an unreadable stored HARNESS session record`` when it cannot read the saved attachment, and `--takeover` replaces that record too.

<!-- src: crates/ax-messaging/src/messaging/attachment.rs (SessionConflict Display); crates/ax-messaging/src/messaging/harness/mod.rs (attach_conflict: only Reachable for another session and Unreadable refuse) -->

### `Agent NAME belongs to HARNESS; this attach targets HARNESS`

The mailbox was registered from one harness, for example Claude Code, and setup is running in another, for example Codex. `--takeover` does not change a mailbox's harness. Choose another `--name` for this session, run setup from the harness the mailbox belongs to, or remove the mailbox with `ax agent remove NAME` and register the name again, which gives it a new identity. See [Agent identities and message acceptance](guides/identity-and-access.md#agent-identities-and-message-acceptance).

<!-- src: crates/ax-messaging/src/messaging/attachment.rs (HarnessMismatch Display) -->

## Receiving messages

### `untrusted Claude registry`

`ax agent sessions` prints this as a diagnostic for a Claude Code session it left out, in the form `session ID: untrusted Claude registry`. Claude Code keeps a registry row for each session process in the `sessions` directory of its configuration root, `~/.claude` by default. ax trusts the row only when it belongs to the account ax runs as, and either no other account can write it or the `sessions` directory belongs to that account and gives no permissions to group or others.

Releases before 0.3.274 also refused a group-writable row inside a private `sessions` directory. Linux accounts with umask 002, the default on Ubuntu, have such rows, so their Claude Code sessions were left out and the [Claude notice hook](guides/messaging-permissions.md#claude-notice-hook) had no effect there. Run `ax update` and restart the service. On a current release, check the owner and mode of the `sessions` directory with `ls -ld ~/.claude/sessions`. It must belong to your account, and `chmod 700 ~/.claude/sessions` removes group and other permissions.

<!-- src: crates/ax-messaging/src/messaging/harness/unix.rs (claude_registry; claude_sessions_into diagnostic `session {id}: {error}`); release/notes/0.3.274.md -->
<!-- tested: 0.3.274 on Ubuntu 24.04 with umask 002 lists the session with no diagnostic. verify: the chmod step on an account whose sessions directory is not private. -->

### A message arrives but the Claude Code session does not act on it

This happens when the session started before `ax agent setup` wrote the Claude notice hook, so ax wrote the notice to the session's socket. A session that bypasses permission prompts may hold such a notice and print `Held peer message — from an unidentified session`. The message stays pending, and `ax messages inbox` lists it. Approve the held notice in the session, or restart the session: setup writes the hook entries to the workspace's `.claude/settings.local.json`, and they take effect in sessions started after setup ran. See [Notices held by Claude Code](guides/messaging-permissions.md#notices-held-by-claude-code) and [Claude notice hook](guides/messaging-permissions.md#claude-notice-hook).

<!-- src: docs/guides/messaging-permissions.md (Claude notice hook; Notices held by Claude Code); crates/ax/src/messaging_cli/claude_permissions.rs (HOOK_EVENTS, ensure_hooks); crates/ax/src/messaging_cli/harness_permissions.rs (claude_hooks on Unix only) -->

### A mailbox shows `unavailable` or `none` after a restart

`ax agent list` shows each mailbox's attachment in the `SESSION` column. `attached` means the saved session endpoint answered. `unavailable` means a session is saved but its endpoint did not answer, which is what a restarted, rebooted or resumed harness process leaves behind. `none` means no session is saved. The mailbox and its messages are kept in each case.

ax tries to find the session again when a notice fails, as [When a session restarts or loses its attachment](guides/messaging-mailboxes.md#when-a-session-restarts-or-loses-its-attachment) describes. To re-attach yourself, run `ax agent setup --name NAME --workspace /work/project` in the intended session, then fetch what is waiting with `ax messages inbox --workspace /work/project --agent NAME`. See [Re-attach by hand](guides/messaging-mailboxes.md#re-attach-by-hand).

<!-- src: crates/ax-messaging/src/messaging/harness/unix.rs (v1_status: attached, unavailable, captured); ax agent list pretty output on 0.3.274 (SESSION column, `none` with no binding) -->

### `the ax host service is not listening at PATH`

No ax service is accepting connections on the socket the message names. The rest of the message says whether the socket is missing (`the service is stopped or still starting`) or refused the connection (`the service is stopped`). A service that has just started reports this briefly, so wait a moment and repeat the command.

`ax messages fetch` and `ax reply` never start the service, because a harness may run them outside its sandbox. On the owner machine, run any other ax command, such as `ax admin status`, which starts the service, then repeat the fetch or reply. On a deployed host, restart the host service with the command for its platform in [Restart running services](update.md#restart-running-services).

<!-- src: crates/ax-messaging/src/messaging/local/unix.rs (unreachable); crates/ax/src/messaging_cli/handlers.rs (resolve_endpoint: only the owner discovery path starts the service; fetch and reply hint) -->

## Sending messages

### A message stays `Queued for forwarding`

The destination host has not accepted the message yet, and the sender's daemon keeps forwarding it. It retries on connection events and with backoff for three days. Check where the message is with `ax messages status MESSAGE_ID`, or list everything that still needs attention with `ax admin status`. Do not send it again, because a second send creates a second message with its own ID.

Check that the other host's service is running and reachable with `ax exec nodes --refresh`. Leave the sender's daemon running until the status reads `Forwarded; accepted by the destination host`. After three days without acceptance the status becomes `Forwarding window expired; acceptance is uncertain`. See [Where a message is](guides/messaging-status.md#where-a-message-is) and [Forwarding and acceptance](guides/messaging-status.md#forwarding-and-acceptance).

<!-- src: crates/ax/src/messaging_cli/views.rs (state_label: Queued for forwarding, Forwarding window expired); crates/ax-messaging/src/messaging/v1/forward.rs (three-day window and retry); docs/native-cli.md (exec nodes --refresh) -->

## Jobs

### A job looks stuck, or the command that submitted it timed out

A harness tool call that times out, or a watch you interrupt, stops only the client's wait. The job keeps running on the runner, and quiet output does not by itself mean it has hung. Return to the same job by its ID with `ax exec status JOB_ID`, `ax exec output JOB_ID --tail 50` or `ax exec watch JOB_ID`. Do not submit the command again, because a new submission starts a second copy. If the job's status reads `still running` and you want it stopped, cancel it with `ax exec cancel JOB_ID`. See [Recover output](tasks-and-results.md#recover-output) and [Waiting and execution deadlines](tasks-and-results.md#waiting-and-execution-deadlines).

<!-- src: docs/tasks-and-results.md (Recover output; Waiting and execution deadlines; Stop the intended job) -->

## Updating

### `ax update` installed a new version but the service still runs the old one

A running service keeps the executable it loaded until it restarts. `ax update` switches the launcher and prints the restart command for your installation:

| Installation | Restart command |
| --- | --- |
| Local client | `ax exec daemon restart` |
| SSH-deployed host, system scope (Linux) | `sudo systemctl restart ax.service` |
| SSH-deployed host, user scope, Linux | `systemctl --user restart ax.service` |
| SSH-deployed host, user scope, macOS | `launchctl kickstart -k user/$(id -u)/dev.getaster.ax.host` |

`ax exec daemon restart` restarts only the local client broker, so a deployed host needs its own service restarted. To confirm the version a runner is running, use the `VERSION` column of `ax exec nodes --refresh` or the `Runner version:` line of `ax exec info buildbox`. Each shows the release the running service reports. See [Restart running services](update.md#restart-running-services).

<!-- src: docs/update.md (Restart running services); docs/native-cli.md (exec nodes VERSION, exec info Runner version); crates/ax/src/host/unix.rs (runner_version is the running binary's crate::VERSION) -->

## Invites

### `the running ax broker predates invite-time delegation refresh`

The full message is:

```text
the running ax broker predates invite-time delegation refresh; run `ax exec daemon restart` and retry
```

You updated ax on the owner machine, but its local broker is still the earlier release. `ax enroll invite` stops before it contacts the runner, so no ticket exists. Run `ax exec daemon restart`, then run `ax enroll invite` again.

<!-- src: crates/ax/src/broker_client.rs (ensure_owner_invite_v2) -->

### `the runner's issuer delegation does not cover a new invite`

The full message names the delegation's expiry:

```text
the runner's issuer delegation does not cover a new invite (expires 2026-12-03T09:00:00Z); update ax on the owner machine, and if it is already updated, run `ax exec daemon restart` there
```

The runner has been updated, but the ax that asked for the invite has not, so it cannot refresh the runner's delegation. The runner created no invite. Update ax on the owner machine and restart its broker with `ax exec daemon restart`. The next `ax enroll invite` refreshes the delegation and creates the invite. See [Issuer delegation refresh](runner-invites.md#issuer-delegation-refresh).

<!-- src: crates/ax/src/enrollment_host/service.rs (create_invite, the legacy null request) -->

### `the runner refused the new delegation: it is not valid yet on the runner`

The message continues `the owner machine's clock is ahead of the runner's; check the clocks`. A delegation that `ax enroll invite` signs is valid from five minutes before the owner machine's clock, and the runner's clock is further behind than that. No ticket was issued. Correct the clock on whichever machine is wrong, for example by turning on network time synchronization, then run `ax enroll invite` again.

<!-- src: crates/ax/src/enrollment_host/service.rs (CLOCK_AHEAD, install, refusal_reply NotYetValid); crates/ax/src/enrollment_host.rs (CLOCK_ALLOWANCE) -->

## Root key

### `profile NAME has no root private key on this machine`

A command that signs as your fleet's root, such as `ax enroll invite` when it refreshes a runner's delegation, `ax enroll revoke` or `ax exec grant`, found no root key for the profile on this machine. The profile already names its root, so do not generate a new one: a new key would be a different root that your runners do not trust. Run the command on the machine that holds the root key, usually the machine you deployed from. To use this machine instead, run `ax key root export --out <FILE>` on that machine, copy the file here over a private channel, and run `ax key root import <FILE>`. Commands that accept `--root-key <FILE>`, such as `ax enroll node`, can also read the key from that file without storing it. Keep the exported file offline afterwards.

<!-- src: crates/ax/src/lib.rs (root_key_elsewhere, root_key_missing); crates/ax/src/key.rs (not_stored) -->

## Next

- [Report a problem](support.md) says where to report a problem this page does not cover, and what to include.
- [Mailboxes and sessions](guides/messaging-mailboxes.md) covers registering a mailbox and re-attaching a session.
- [Jobs and results](tasks-and-results.md) covers job states, output recovery and cancellation.
