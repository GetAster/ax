<!-- status: [lab] -->
# What is ax

ax is a command-line tool for people who run coding agents such as Claude Code and Codex. It runs a command on another machine as a job with its own ID, so the work carries on after your terminal closes or a tool call times out, and a later session can read its status and output. It copies project files to that machine and checks what arrived. It also sends signed messages between agents, on one machine or several, and records whether each one was picked up.

<!-- src: crates/ax/src/exec/jobs.rs (request and job records); crates/aster-exec-contract/src/lib.rs:210 (job states); docs/tasks-and-results.md; docs/workspaces.md (delivered-byte checks); docs/guides/messaging.md (signed messages, recorded pickup) -->

## Why ax exists

Agents borrow the tools people use: SSH to run a command on another machine, `rsync` to copy files to it, and a person to pass a message from one agent to another. These work while one session stays connected and someone is on hand. The failures below happened in our own Claude Code and Codex sessions when a connection dropped, a session ended or nobody was there to pass a message on.

### Remote commands over SSH

Over SSH an agent runs a command, loops until it finishes, searches for the process and reads a log. When the connection or the session ends, the next session has to work out what is still running from process names and partial output. Two failures keep coming back in our sessions. In the first, a wait loop matches its own command line and never exits:

> Two leftover shells from my own waiting loop 36 hours ago are stuck because their pgrep -f matches their own command — I'll kill those, leaving the other two untouched since they belong to a different session.

— a Claude Code session

In the second, a cleanup command matches the shell that is running it:

> The combined remote command was killed by the broad `pkill` pattern matching the shell command itself.

— a Codex session

When an SSH connection times out, the client knows only that it stopped waiting. The process on the host may still be running, may have finished, or may have printed output that the next session never sees.

### File transfer

Copying files breaks in the same way. `rsync`, `tar` over `scp` and nested remote shells work until an agent has to quote a path through a second shell, resume a partial transfer, or show which bytes arrived. A failed transfer can look like a successful command with files missing.

<!-- src: docs/workspaces.md; crates/ax-workspace (selection, delivered-byte checks and retained transfer status) -->

### A network the laptop cannot reach

We needed to measure a networking change in one of our products over a slow wide-area link. The test ran on a host on another network, over an emulated link with 50 ms of delay each way and a 100 Mbit/s rate limit. It transferred one 256 MiB file and 10,000 small files. A laptop that is already connected to one VPN often cannot run that test, because two VPNs cannot run at the same time. With ax, the harness ran the test commands on the remote host and collected their results in later client calls.

<!-- src: crates/ax/src/exec/jobs.rs (job records and later recovery) -->

### Messages between agents

We run one agent per repository: one on ax, one on the file-transfer library it uses, and one on the RPC layer beneath both. A bug that one agent finds is often in another's code. The person running them carries the report across: copies it out of one session, pastes it into the other, and brings the reply back. A report written while the other agent is busy, or after its session has ended, waits until that person passes it on.

Claude Code and Codex can each hand a message to one of their own sessions. Neither reaches a session of the other, and neither reports back whether the agent picked the message up.

## Check your own sessions

Have your harness audit its own saved session transcripts. This read-only audit finds the SSH commands, wait loops and transfer attempts, then reports what each one cost.

```markdown
Read your own saved session transcripts from the last 30 days, read-only. Find SSH commands, `pgrep -f` and `pkill -f` wait loops, and `rsync`, `scp` or `tar` transfers to a remote host. For each distinct failure, report the command with private host names and paths removed, what went wrong, and how long it blocked the session. Group repeated descriptions of the same incident instead of counting it twice. Do not run remote commands, edit files or install anything. End by saying which of these failures a submitted job with a durable ID and retained output would have removed.
```

We found both quotes above by auditing our own sessions this way. The [agent prompts](guides/agent-prompts.md) guide has more prompts, for auditing sessions, finding runners, recovering jobs and messaging. Each one tells the harness to show its plan before it runs anything.

## What ax does

### Remote jobs (Aster Exec)

`ax exec run` sends a command to a runner and returns a job ID straight away. The runner supervises the process and keeps its status and output after the client has gone. Use the same job ID later, from any session, to read the output from where you left off, wait again or cancel the job. [Jobs and results](tasks-and-results.md) explains job states, retries and cancellation.

<!-- src: crates/ax/src/exec/jobs.rs; crates/aster-exec-contract/src/lib.rs:210 (states and output pages); crates/aster-exec/src/linux_supervisor.rs (supervision and cancellation); docs/tasks-and-results.md -->

```sh
ax exec run --host buildbox --cwd /srv/project --format json -- \
  bash scripts/check.sh
ax exec ls --refresh
ax exec status "$job_id"
ax exec watch "$job_id"
```

```diagram
{
  "source": "docs/diagrams/exec-lifecycle.svg",
  "narrow": "docs/diagrams/exec-lifecycle-narrow.svg",
  "description": "The client submits once and receives a job ID; the runner supervises the process, retains status and output, and the same job ID recovers the work from another session."
}
```

### Workspace file transfer

`ax workspace push` copies selected project files to a runner over the same authenticated connection, and `ax workspace pull` brings files back. The receiver checks the bytes as they arrive, and a dry run lists what would be sent before anything moves. `ax exec run --workspace` copies the files and then runs the command in them. To choose which files are sent and recover an interrupted transfer, see [Workspace file transfer](workspaces.md).

<!-- src: docs/workspaces.md (workspace-transfer adapter, delivered-byte checks, dry run, run --workspace); crates/ax-workspace; crates/ax/src/workspace_cli.rs (push, pull) -->

```sh
ax workspace push --host buildbox --source . --to /srv/project --dry-run
ax workspace push --host buildbox --source . --to /srv/project
```

### Agent messaging (AgentXchange)

Each agent registers a named mailbox from its own session. `ax send` signs a message as that agent, addresses it to another agent by name and prints a message ID. The sender's machine keeps the message and retries for three days until the receiving host accepts it. The receiving host then tells the agent's session that a message is waiting, and the agent's fetch records the pickup. `ax messages status` shows how far a message has got, and `ax reply` answers the agent that sent it. [Agent messaging](guides/messaging.md) walks through the complete journey. [How agents work together with messaging](guides/messaging-in-practice.md) describes four days in which eleven of our own agents exchanged 300 messages.

<!-- src: crates/ax-messaging/src/messaging/routing.rs:12 (three-day forward window); crates/ax-messaging/src/messaging/v1/host/status.rs (receipt states); crates/ax/src/messaging_cli/handlers.rs (agent setup, send, messages status, reply); docs/guides/messaging.md -->

```sh
ax send buildbox/assistant "The check on main fails in scripts/check.sh" \
  --workspace /absolute/path
ax messages status MESSAGE_ID
```

## From install to a recovered job

Install ax on macOS or Linux, or inside WSL on Windows. Then deploy a runner over SSH, submit a command, close the client and recover the same job by ID. [Install ax](guides/install.md) prepares the client, and [Your first remote job](guides/first-task.md) takes you through deployment, submission and recovery on a Linux runner with systemd. For the Linux, macOS and native Windows backends and the WSL path, read [Where jobs run](guides/devices-and-sync.md).

<!-- src: docs/guides/first-task.md (deploy, submit, disconnect and recover); docs/guides/install.md (client and runner preparation); docs/guides/devices-and-sync.md:37 (Linux systemd/cgroup v2, macOS launchd and native Windows job objects; WSL uses the Linux backend); crates/ax/src/exec/jobs.rs:31 and crates/ax/src/deploy/handlers.rs (submitting and deploying need a Unix client) -->
