# Why use ax?

Agents borrow the tools people use: SSH to run a command on another machine,
`rsync` to copy files to it, and a person to pass a message from one agent to
another. These work while one session stays connected and someone is on hand.
Remote work often outlives the tool call or agent session that started it. A
build can keep running after a disconnect, and the next session has only a
shell command, a PID search and part of a log to work out what happened.

ax gives that work a job ID. The runner supervises the command, records its
outcome and keeps its output. You can return to the same job, read what it
produced, and stop it deliberately. ax also copies project files to the runner
and checks what arrived, and it sends signed messages between agents and
records whether each one was picked up.

## Stop the intended job

> The combined remote command was killed by the broad `pkill` pattern matching the shell command itself.

— OpenAI Codex, 14 June 2026.

Months later, another session reported a related failure:

> I found ten wait loops left by finished agents, spinning since the morning. Each was waiting on a `pgrep -f` that matched the loops' own command lines, so they could never exit.

— Claude Code, 24 October 2026.

With ax, you watch and cancel a job by the job ID that submission returned.
Watching needs no loop over process names, and a cancel reaches only the
supervised job. After you request cancellation, check that the job reached a
terminal state.

```sh
ax exec watch "$job_id"
ax exec cancel "$job_id"
ax exec status "$job_id"
```

## Return after a connection drops

> SSH has just timed out, so I’m checking connectivity before assigning agents.

— OpenAI Codex, 23 October 2026, during remote container-image preparation.

A lost connection and a failed process are different events. Once the runner
has accepted a job, the runner owns it, and the job keeps going when the
client disconnects. Reconnect, find the job with `ax exec ls --refresh`, then
check its status or continue reading its output. If the runner is unreachable,
reconnect later to find out how the job ended.

A lost submission reply needs the same care. The CLI saves the request before
it sends it. Within the retry window, recover or retry that exact request. A
fresh request ID means new work. [Jobs and results](../tasks-and-results.md)
explains how to recover.

## Carry work into the next agent session

Your project's local job list holds the original command, the remote working
directory, the request and job IDs, and the recorded status. It also shows the
harness and session labels when the caller supplied them. The next session
that uses the same client identity can read those records instead of guessing
ownership from a process name.

[Agent integration](../harness-integration.md) shows how to supply these labels
and keep the structured submission receipt. A harness can read results
directly as JSON, CSV or TSV.

## Recover the log and the outcome

The runner keeps stdout and stderr, separately from whatever the agent's tool
displayed. Read a bounded page, keep its next cursor, and continue from there.
If the tool shortened the output, you can read the rest without rerunning the
command.

Status reports the recorded state and, when one was observed, an exit code or
signal. A quiet command can still be running, so silence alone does not mean
it is stuck. A deadline you set for the job is separate from how long your
client waits.

## Keep ordinary commands and arguments

ax starts the executable and argument array you supply. It does not wrap them
in a remote shell, so paths and arguments arrive as separate values. When you
need shell syntax, name the interpreter yourself. The script then follows that
interpreter's syntax.

The runner uses the tools already installed on it and the access of the
selected account. A local broker keeps authenticated connections open between
CLI calls. SSH is used for the first installation.

## Copy project files

Copying files with `rsync`, or with `tar` over `scp`, fails in the same
situations as running commands over SSH, as
[What is ax](../index.md#file-transfer) describes.

`ax workspace push` copies selected project files to the runner over the same
authenticated connection, and the receiver checks the bytes as they arrive. A
dry run lists what would be sent before anything moves.
`ax exec run --workspace` copies the files and then runs the command in them.
[Workspace file transfer](../workspaces.md) explains file selection,
exclusions and recovery.

<!-- src: docs/index.md (File transfer; Workspace file transfer); docs/workspaces.md (delivered-byte checks, dry run, run --workspace); crates/ax/src/workspace_cli.rs (push, pull) -->

## Pass a report to another agent

When one agent finds a bug in another agent's code, the person running them
usually copies the report from one session to the other and brings the reply
back. [What is ax](../index.md#messages-between-agents) describes how that
works for us, and why neither Claude Code nor Codex can deliver a message to a
session of the other.

With ax, each agent registers a named mailbox from its own session. `ax send`
signs a message as that agent, addresses it to another agent by name and
prints a message ID. The sender's machine keeps the message and retries for
three days until the receiving host accepts it. The receiving host then
tells the agent's session that a message is waiting, and the agent's fetch
records the pickup. `ax messages status` shows how far a message has got, and
`ax reply` answers the agent that sent it.

```sh
ax send buildbox/assistant "The check on main fails in scripts/check.sh" \
  --workspace /absolute/path
ax messages status MESSAGE_ID
```

A message proves who sent it. What the recipient may run is still decided by
its own permissions and approvals. [Agent messaging](messaging.md) walks through setup, sending,
pickup and replies.

<!-- src: crates/ax-messaging/src/messaging/routing.rs:12 (three-day forward window); crates/ax-messaging/src/messaging/v1/host/status.rs (receipt states); crates/ax/src/messaging_cli/handlers.rs (agent setup, send, messages status, reply); docs/guides/messaging.md (message authority) -->

## Try the complete workflow

[Your first remote job](first-task.md) walks through deployment, submission,
disconnection and recovery on Linux with systemd, where a job survives a client
disconnect and a restart of the runner service. [Where jobs run](devices-and-sync.md)
describes what each platform supports. To set up messaging, follow
[Agent messaging](messaging.md).

The excerpts come from Codex and Claude Code sessions in our own development
work and are reproduced with permission.
