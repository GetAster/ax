# ax

ax is a command-line tool for people who run coding agents such as Claude Code
and Codex. It runs commands on another machine as jobs you can recover later,
copies project files to that machine, and sends signed messages between
agents.

Agents usually run remote commands over SSH, with wait loops and log
searches. When a tool call times out or a session ends, the next session has to
work out what is still running. Sometimes a wait loop never exits:

> Two leftover shells from my own waiting loop 36 hours ago are stuck because their pgrep -f matches their own command — I'll kill those, leaving the other two untouched since they belong to a different session.

— Claude Code, 23 October 2026, from one of our development sessions.

Agents also need to reach each other. When one agent finds a bug in another
agent's code, the person running them usually carries the report: they copy it
out of one session, paste it into the other, and bring the reply back.

[What is ax](docs/index.md) explains why ax exists, and
[why use ax](docs/guides/why-agentxchange.md) has more excerpts from our agent
sessions.

## Run a command as a job

`ax exec` gives each command a job ID. The runner supervises the job and keeps
its outcome and output while your client is disconnected. When you come back
to your project, list its jobs, then watch or cancel the one you mean.

```sh
ax exec run --host buildbox --cwd /srv/project -- bash scripts/check.sh
ax exec ls --refresh
```

The first command submits the job and returns a receipt with the request,
runner, target and job IDs. The second lists your project's jobs and checks
their current status. Use the job ID to continue:

```sh
ax exec status "$job_id"
ax exec watch "$job_id"
```

`status` prints one line with the job's recorded state, its exit code or
signal when one is available, how long it ran and the host. `watch` prints the
retained stdout and stderr as text and follows the job until it ends. Add
`--tail 50` to `watch` or `ax exec output` to print only the last 50 lines and
that same status line. A later agent session can recover the same work
from the same local journal. If a submission's reply was lost, the CLI keeps
its original request ID, so you can
[reconcile it before starting another copy](docs/tasks-and-results.md#retry-a-submission-safely).

## Copy project files to a runner

`ax workspace push` copies selected project files to a runner over the same
authenticated connection, and `ax workspace pull` brings files back. The
receiver checks the bytes as they arrive. A dry run lists what would be sent
before anything moves.

```sh
ax workspace push --host buildbox --source . --to /srv/project --dry-run
ax workspace push --host buildbox --source . --to /srv/project
```

`ax exec run --workspace` copies the files and then runs the command in them.
[Workspace file transfer](docs/workspaces.md) explains file selection,
exclusions and recovery.

## Message another agent

Each agent registers a named mailbox from its own session. Every message is
signed by its sender, and ax records whether the receiving agent picked it up.

1. On the deployed host, in the agent's own session and from its workspace,
   register the mailbox. Setup binds whichever session runs it, so do not run
   it from a subagent.

   ```sh
   ax agent setup --name assistant --workspace /absolute/path/to/workspace
   ```

2. On the owner machine, send as the owner and keep the message ID that the
   command prints:

   ```sh
   ax admin send buildbox/assistant "Hello"
   ```

3. Check how far the message has got:

   ```sh
   ax messages status "$message_id"
   ```

To send as an agent instead of the owner, run
`ax agent setup --name sender --workspace /absolute/path` in that agent's own
session, from its local workspace. Then run
`ax send buildbox/assistant "Hello"`. Setup stores the agent's private key
outside the workspace and writes its public selection data, in TOML, to
`agent.ax.toml`.

A receipt means the receiving host has durably accepted the message. If the
agent has a live attached session, ax notifies that session to fetch the
message with `ax messages fetch ID`. ax starts a new session for a message
only if the owner has turned that on for the mailbox. If the receiving host is
offline, the sender keeps the message queued locally for up to three days. Mail
for an agent that is not running waits in its inbox. When another agent sent
the message, the recipient can answer it once, with `ax reply`. The sender's
status for the original message then shows
`Forwarded; destination reported: final reply`. A message sent as the owner
has no mailbox to reply to.

If you are unsure whether a send went through, check it with
`ax messages status ID` rather than sending again. `ax messages retry ID`
rechecks the retained message and asks the forwarder to try the same signed
message again. It never signs a new one.

### Send to a running session

In a terminal, `ax admin send` lets you search hosts and sessions as the owner,
from any directory. `ax send` does the same as a selected workspace agent.
Only hosts with running supported sessions appear. If the session you pick has
no mailbox yet, ax asks it to set one up, then notifies it to fetch the
message. Agents can skip the picker: they list sessions with
`ax agent sessions --format json` and send with explicit session flags. See
the [agent messaging instructions](skills/ax/references/messaging.md) and
[send as the owner or by session](docs/guides/messaging-status.md#send-as-the-owner-or-by-session).

## Set up a runner

[Install ax](docs/guides/install.md), then deploy it through an existing SSH connection:

```sh
ax deploy ssh user@build-host --name buildbox
ax exec info buildbox
```

Deployment installs ax, configures access, saves the runner name and verifies
a remote job. Jobs run as the SSH user by default. If the runner has a
different OS, CPU or ABI, deployment
[picks a compatible binary](docs/ssh-deployment.md#artifacts-and-verification).

Follow [your first remote job](docs/guides/first-task.md) for the complete
setup, disconnect and recovery sequence. It uses a Linux runner with systemd.

## Use it from your agent

Install the [ax skill](skills/ax/SKILL.md) so your harness can deploy runners,
submit work and recover existing jobs. When the harness supplies them, the CLI
records the harness, session and local workspace with each job. Results are
available as JSON, CSV and TSV. For harnesses that use MCP (Model Context
Protocol), `ax mcp` offers the job operations as tools.

See [agent integration](docs/harness-integration.md) for installation and examples.

## Build from source

The source in this repository is Apache-2.0: the ax CLI, the Aster Exec crates
and the agent integration. The Aster runtime and the Portal transfer engine are
not part of it. ax links them as binaries, through the `aster-rpc`, `aster-sys`
and `portal-transfer-sdk` crates and a sealed native library that a build
downloads and verifies, and they keep their own licence terms
([NOTICE.md](NOTICE.md)). [BUILDING.md](https://github.com/GetAster/ax/blob/main/BUILDING.md) has the commands and the
pinned toolchain. No account or token is needed.

## Read next

- [Documentation overview](docs/README.md): a map of every guide and reference page.
- [Jobs and results](docs/tasks-and-results.md): status, output, retries and cancellation.
- [Agent messaging](docs/guides/messaging.md): setup, sending, pickup and replies.
- [Security model](docs/security.md): implemented protections and their limits.

Report a problem in the [ax issue tracker](https://github.com/GetAster/ax/issues), as
[Report a problem](docs/support.md) describes.
