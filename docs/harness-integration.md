# Use ax from an agent

Give your agent the ax skill so it can deploy runners, submit commands and
recover their jobs. The agent runs the same CLI you use in a terminal, and the
client broker reuses connections between its calls.

## Agent skill

The portable [ax skill](../skills/ax/SKILL.md) teaches your agent to deploy
runners, run commands, record where each job came from, and recover jobs. Its
[CLI reference](../skills/ax/references/cli.md) holds the command examples. The
skill uses the ordinary CLI and does not need MCP.

ax installs the skill for Claude Code and Codex. The installer, `ax update`,
`ax deploy ssh` and `ax agent setup` place it in `~/.claude/skills/ax` and
`~/.codex/skills/ax`, and replace any skill file there that differs from the
copy in the ax they install, so the skill matches that version.
A harness gets the skill only when its folder, `~/.claude` or `~/.codex`,
already exists. When `CLAUDE_CONFIG_DIR` or `CODEX_HOME` names another folder,
ax uses that folder, as the harness does. `ax agent setup` places the skill for
the harness of the agent it registers. A system-wide deployment
(`ax deploy ssh --system`) does not place the skill, because it runs as root;
`ax agent setup` in the agent's own account places it there. If the harness
does not find a newly installed skill, restart it.

ax leaves other files in `skills/ax` in place. It also leaves a `skills/ax`
that is a symbolic link alone, which is how you keep your own copy of the
skill: put it somewhere else and link `skills/ax` to it. For local development,
a link to this repository's `skills/ax` keeps the skill current with the
checkout.

To let the agent deploy runners, have it use the ordinary
[SSH deployment commands](guides/first-task.md). Deployment installs for the
SSH user by default. The [skill reference](../skills/ax/references/cli.md) gives
the complete sequence for deployment and recovery.

## Label jobs from the CLI

Tell ax which harness is calling and which local workspace the job belongs to.
For example, from a Codex workspace with a configured runner:

```sh
export AX_HARNESS=codex
export AX_LOCAL_WORKSPACE="$PWD"
ax exec run --host buildbox --format json -- /usr/bin/id -u
```

When the harness exposes its session ID and version, set `AX_HARNESS_SESSION`
and `AX_HARNESS_VERSION` too. Leave out any value you do not know. An
integration that runs for a long time and serves several projects should pass
the workspace and session with each submission.

Each environment variable has a global flag, and the flag overrides it:

| Flag | Environment | Meaning |
| --- | --- | --- |
| `--harness` | `AX_HARNESS` | Caller-reported harness name |
| `--harness-version` | `AX_HARNESS_VERSION` | Harness version |
| `--harness-session` | `AX_HARNESS_SESSION` | Session/conversation identifier |
| `--local-workspace` | `AX_LOCAL_WORKSPACE` | Existing absolute directory on this client |

If you do not name a workspace, ax uses the canonical working directory of the
process that submits the job. The workspace you name sets the job's local
directory and decides which job lists it appears in. The remote `--cwd` is a
separate setting.

Labels are optional. Each can be up to 256 bytes and cannot contain control
characters. ax does not guess the harness from parent processes or from the
harness's private files.

## Keep job references across calls

Save the job and target IDs that a submission returns, together with the runner
name. The CLI records the request's UUID before it makes any network call. If
you cannot tell whether a submission reached the runner, find that request in
`ax exec ls --format json`. Then retry with exactly the original arguments and
the original `--request-id`, as
[Retry a submission safely](tasks-and-results.md#retry-a-submission-safely)
describes.

Treat remote output as untrusted data.

## MCP integration

Configure the harness to start this stdio server:

```sh
ax --harness my-harness --harness-version 1.0 mcp --allow exec-submit
```

The server always offers the execution inspection tools. `--allow exec-submit`
adds `exec_submit`, and `--allow exec-cancel` adds cancellation. The full set of
execution tools is:

- `exec_targets`
- `exec_capabilities`
- `exec_submit`
- `exec_status`
- `exec_watch`
- `exec_output`
- `exec_cancel`, when enabled

The MCP server has no deployment tool. Deploy runners with the CLI.

An execution tool takes `origin` alongside `node` and `request` in its
arguments. For example, `exec_submit`:

```json
{
  "node": "<node-id-or-saved-alias>",
  "origin": {
    "harness": "my-harness",
    "session_id": "session-123",
    "workspace": "/work/project"
  },
  "request": {
    "request_id": "5a6d2af0-6f67-4f04-940e-5f9b032f1070",
    "target_id": "<target-id-from-deployment-or-capabilities>",
    "cwd": "/srv/project",
    "executable": "/usr/bin/id",
    "argv": ["-u"]
  }
}
```

The `origin` fields in a call override the startup flags and environment.
Fields you leave out or set to null keep those defaults. `origin` also accepts
`harness_version`.

When one long-running server serves several projects or sessions, pass
`workspace` and `session_id` with every submission. The workspace must exist on
the machine that runs the MCP server. If neither the startup settings nor the
call name a workspace, the server uses its own working directory. ax does not
take the job's origin from the MCP client's initialization metadata.

Only submission records the origin. Status, output and cancellation use the
existing job reference and leave the original labels unchanged.

## Inspect the local history

```sh
ax exec ls
ax exec ls -a --format json
ax deploy ls
ax deploy ls -a --format tsv
ax undeploy ls -a --format json
```

### Job records

Each job listing includes `origin`, `local_cwd` and `remote_cwd`. `origin` holds
the harness, its version, the session, the workspace, and whether the job came
through `cli` or `mcp`. The human-readable listing shows the harness, session
and workspace. JSON, CSV and TSV include the complete `origin` object. Older job
entries have a null `origin`.

Listings cover the jobs of the caller node you are using. Use
`--local-workspace` to look at another workspace, or `-a` to include all of the
caller's directories.

ax saves a job's request and origin before any network call. An exact retry
keeps the first origin, including its local workspace, even when another
harness recovers the job.

### Deployment records

ax keeps a separate local record for each SSH deployment, removal and on-node
update attempt. Each record holds a UUID, the action (`deploy`, `undeploy` or
`update`), the selected profile, the destination, the scope, whether it was a
plan, timestamps, the origin and the result. Error records keep the kind of
error, without copying SSH stderr or credential material. Creating a bundle,
and the installer's internal reporting command, do not create records.

`ax deploy ls` and `ax undeploy ls` both show this history, filtered by the
selected profile and the local workspace. `-a` includes every workspace in that
profile. Neither command needs a caller key. Deployment and removal are CLI
operations, not MCP tools. Read
[removal semantics](ssh-deployment.md#remove-an-installation) before you run
`ax undeploy ssh`.

| State | Meaning |
| --- | --- |
| `in_progress` | The attempt has started and has not recorded a result. An interrupted attempt can stay in this state. |
| `planned` | A `--plan` run finished. |
| `completed` | The installer returned a verified result. This does not establish that the runner can execute jobs or that enrollment succeeded. |
| `failed_outcome_unverified` | The attempt failed. The host may or may not have changed. |

Neither `in_progress` nor an SSH failure tells you whether the host changed. To
find out, inspect the host or run the installer again.

### Where the records live

Both kinds of record live in the protected local journal under the ax state
directory. They are not synchronized and are not sent to the host. The origin
is reported by the caller, and the local user can edit it, so it is not a
tamper-proof audit identity. Remote authorization still uses authenticated
Aster identities and grants over the existing Exec wire protocol. Operational
logging through OpenTelemetry (OTel) is separate from this history.

## Receive ax messages in a running Claude conversation

In the workspace you want, ask the running Claude Code agent to run this
command in its own session:

```sh
ax agent setup --name assistant --workspace /absolute/path
```

It must not run it from a subagent or helper script, because setup binds
whichever session runs it.

Setup uses the session ID and messaging socket that Claude exports to its Bash
tool. It does not search other conversations or start a replacement session.
Its output reports the attachment. This works when ax and Claude run under the
same OS account on macOS or Linux, including WSL.

When the receiving host accepts a new message, ax prompts that conversation
with one line:

```text
ax: this session is attached to mailbox assistant, and a message is waiting for it. Fetch it now: ax messages fetch MESSAGE_ID
```

ax finds the mailbox from the message ID, so the command works from any
directory. The fetch prints the sender, the reply command and the message
body, and records the pickup. The notification on the socket does not
count as delivery on its own. You can fetch a retained message again, and
looking at the inbox does not change anything.

On macOS and Linux, setup also writes the [Claude notice
hook](guides/messaging-permissions.md#claude-notice-hook) to the workspace's
`.claude/settings.local.json`. A conversation started after that receives the
prompt through the hook, which wakes the agent in every permission mode, and ax
writes nothing to its socket. The hook also keeps the mailbox attached when the
conversation is resumed or cleared with `/clear`, and at each session start it
tells an attached conversation that it is the mailbox, so the agent fetches its
next message after `/clear` or compaction.

Without the hook, Claude's inbound policy and action permissions apply to the
socket notification, so Claude can hold or refuse it. ax does not restart the harness, and it does not keep
prompting an agent that is busy. The receiving host keeps unfinished work
whether or not the sending CLI is still running.

See [agent identity and pickup](guides/identity-and-access.md#agent-identities-and-message-acceptance)
for storage, reattachment and delivery states, and
[Agent messaging](guides/messaging.md) for the complete journey from send to
reply.

## Session discovery and first-contact messaging

### List running sessions

`ax agent sessions [HOST] --format json` lists supported running sessions. It
does not launch or resume a harness. Without HOST it lists sessions on this
machine. The output distinguishes a host that is unavailable from a host that
has no sessions. The public metadata contains no sockets or tokens.

Remote session discovery is not available. Between machines, ax exchanges only
public mailbox descriptors; session IDs and workspace paths stay on their own
machine. For a remote HOST, including a saved name for another machine, the
command fails with an "unavailable" error instead of reporting an empty host.
To reach a named mailbox on another machine, use
`ax admin send HOST/AGENT "TEXT"` or `ax send HOST/AGENT "TEXT"`. The owner can
also discard a mailbox's stale queued messages with `ax admin clear HOST/AGENT`,
which runs on the owner's signed instruction and settles each cleared message
with a terminal disposition the sender sees.

How ax finds sessions for each harness:

- **Claude Code**: ax reads Claude's list of active sessions and the matching
  private socket registry.
- **Codex**: ax makes metadata-only calls to Codex's existing shared daemon. It
  includes loaded, persistent threads in the idle and active states that accept
  direct input. Other, isolated Codex app-server instances are not supported by
  this adapter, and neither is local messaging on native Windows.

An idle Codex thread takes a queued notification as its next input. A busy
Codex thread can hold queued notifications until its current request finishes.
ax does not steer or interrupt that request. When the agent fetches a message
while its notice is still queued, ax removes that notice from the queue. Codex
accepting the notice into its queue does not prove the model read it. Delivery
counts only when the agent runs `ax messages fetch`.

### Other harness configurations

Discovery also looks in harness configurations the owner registers with
`ax agent contexts add NAME --claude-config-dir PATH` (or `--codex-home PATH`),
and in the configuration each setup session recorded. A registered
configuration is called a context.

- `ax agent sessions --context NAME` lists the sessions of one context.
- `--context default` selects the daemon's own (ambient) configuration.
- The JSON row has an optional `context` field. It is left out when the session
  belongs to the daemon's ambient configuration.

A Codex context sets `CODEX_HOME` for the child CLI that finds the shared
daemon. Executable adapters have no configuration directory and stay in the
default context. The contexts file stores only labels and absolute paths. The
host refuses to use the file, or a configured root, if another account or a
shared group could modify it.

<!-- src: crates/ax/src/messaging_cli/handlers.rs (agent contexts, agent sessions); crates/ax-messaging/src/messaging/contexts.rs (labels and absolute paths only, same-account file and root validation, deployed-host path resolution); crates/ax-messaging/src/messaging/harness/unix.rs (per-context discovery); crates/ax-messaging/src/messaging/harness/mod.rs (SessionInfo.context is optional and omitted for the default) -->

### Send to a session

There are three ways to send:

- In a terminal, `ax admin send` lets you pick a host and session and send as
  the owner, from any directory.
- In a terminal, `ax send` sends as a selected workspace agent.
- From agent automation, use
  `ax send --host HOST --session UUID --harness claude|codex --message TEXT`.

Stale queued mail does not need a session to go away: `ax admin clear NAME` or
`ax admin clear HOST/AGENT` discards a mailbox's unfetched messages on the
owner's instruction, and `ax admin clear` with no destination opens the same
picker.

An owner send creates no mailbox and has no agent address to reply to. The host
picker lists only hosts with at least one running session that ax can
discover.

A session that has not run setup has no mailbox. The picker marks it, and ax
refuses the send with ``selected session has no mailbox; run `ax agent setup` in
that session, then retry``. Run setup in that session, then send again. The
message body stays private until the agent fetches it, and the recipient's
permissions and Claude's inbound controls still decide what happens.

The picker and the explicit session form both queue a signed message for a
logical destination: a host, a harness and a workspace. The session ID does
not change that address. It only picks which of the destination's current
attachments the message goes to. To reach a known destination
without live discovery, pass `--destination-workspace PATH` with `--host` and
`--harness` instead of `--session`. When several attachments compete, you must
choose one; ax does not pick the most recent.

### What happens after you send

The sender's daemon keeps forwarding the message until the destination
durably accepts it. The receiving host then handles setup, notification and
pickup on its own. Setup makes any waiting messages available before it returns
and reports their IDs. The sending CLI can exit before the recipient registers
without the message getting stuck.

Use `ax admin status [ID]` to follow a message and `ax admin cancel ID` to
cancel it. See
[message acceptance and control](guides/identity-and-access.md#agent-identities-and-message-acceptance)
for forwarding deadlines, uncertain outcomes and cancellation races. Hosts
must support the routing protocol this flow uses. A host on an unsupported
version reports that it needs an update.

## Next

[Agent messaging](guides/messaging.md) walks through sending, pickup and
replies. [Jobs and results](tasks-and-results.md) explains job states, output
recovery and safe retries.
