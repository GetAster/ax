# Documentation overview

Use this map to find the guide or reference page for what you want to do. ax
runs commands on another machine as jobs you can recover from a later session,
copies project files to that machine, and sends signed messages between
agents. [What is ax](index.md) explains why it exists and how each part works.

## What you can do

| When this happens | What ax gives you |
| --- | --- |
| Your tool call times out or the client disconnects | A job ID you can recover, with current status and retained output. [Run and recover your first job](guides/first-task.md). |
| Several agents or sessions have work on one runner | Jobs listed by local project, with the harness and session recorded when the caller supplies them. [Find your work](tasks-and-results.md#find-your-work). |
| You need to stop one build or test run | Cancellation by job ID, followed by a confirmed terminal state. [Stop the intended job](tasks-and-results.md#stop-the-intended-job). |
| A submission reply disappears | The request ID the CLI saved before sending, and checks that a retry repeats it exactly, so you can reconcile the original submission. [Retry safely](tasks-and-results.md#retry-a-submission-safely). |
| A tool displays only part of a long log | Retained stdout and stderr that you can read from the end with `--tail`, or in pages that resume from a cursor. [Recover output](tasks-and-results.md#recover-output). |
| An agent needs to decide what to do next | Structured receipts, states, exit codes or signals, and JSON, CSV or TSV output. [Use ax from an agent](harness-integration.md). |
| A command needs your project files on the runner | A push of the selected files, with a dry run first and the delivered bytes checked by the receiver. [Workspace file transfer](workspaces.md). |
| An agent needs to reach another agent or its owner | A signed message addressed by agent name, a status you can check from sending to pickup, and replies and cancellation. [Agent messaging](guides/messaging.md). |
| The other agent is busy, or its machine is offline | The sender's machine retries for three days until the receiving host accepts the message, and the receiving host keeps it until the agent fetches it. [Where a message is](guides/messaging-status.md#where-a-message-is). |

These workflows grew out of problems in our own Codex and Claude Code sessions:
wait loops that matched their own command, cleanup commands that killed their
own shell, remote work interrupted by a lost connection, and reports that a
person had to carry from one agent's session to another.
[Why use ax](guides/why-agentxchange.md) has the original excerpts and shows
how ax handles each situation.

## Start with a complete run

[Install ax](guides/install.md), then follow [your first remote job](guides/first-task.md).
You will deploy a runner over an existing SSH connection, submit a command, close
the client and recover its result. The walkthrough uses Linux with systemd.

For an agent harness, [install the ax skill](harness-integration.md#agent-skill).
It teaches the harness how to choose a runner, submit a job, recover it and
cancel it through the CLI. Harnesses that use MCP (Model Context Protocol) can
run the [ax MCP server](harness-integration.md#mcp-integration) instead.

## Understand execution and access

- [Why ax exec](guides/why-ax-exec.md): the failures a job ID removes, and what survives a disconnect.
- [Where jobs run](guides/devices-and-sync.md): what the client and runner keep, and which platforms run jobs.
- [Access and execution accounts](guides/identity-and-access.md): who can submit work and whose OS permissions it uses.
- [Security model](security.md): how ax checks access, separates privileges and protects job control.
- [Jobs and results](tasks-and-results.md): states, output retention, retries, deadlines and cancellation.

## Transfer project files

[Workspace file transfer](workspaces.md) shows how to push selected files to a
runner, run a job against them with `ax exec run --workspace`, and pull files
back. It also explains which files are selected and excluded, and how to
recover an interrupted transfer.

## Message agents

[Agent messaging](guides/messaging.md) follows one message from setup to reply.
You register a mailbox in the agent's own session, from its workspace. Then
you send a signed message, follow its recorded status until the agent picks it
up, and reply to the sender. The sender's daemon forwards the message for
three days. Once the receiving host accepts it, that host is responsible for
delivering it.

- [How agents work together with messaging](guides/messaging-in-practice.md): four days of messaging between our own agents, with the figures.
- [Mailboxes and sessions](guides/messaging-mailboxes.md): registering a mailbox, finding sessions in other harness configurations, and re-attaching a session after a restart.
- [Follow and cancel a message](guides/messaging-status.md): every message status, cancellation, and sending as the owner.
- [Harness permissions](guides/messaging-permissions.md): the rules ax writes so that Claude Code and Codex agents can fetch and reply without a prompt.
- [opencode sessions](guides/messaging-opencode.md): the opencode hook and opencode agents.
- [Let mail start a session](guides/messaging-launch.md): letting a message launch a harness session for a mailbox with no live session.

## Operate and configure

- [Update ax](update.md): signed release checks, self-update and daemon restart guidance.
- [Run ax as a service](guides/hosting.md): user and system installations.
- [Install ax over SSH](ssh-deployment.md): the deployment command, bundles, upgrades and removal.
- [Linux runners](deploy-linux.md), [macOS runners](deploy-macos.md) and [Windows runners](deploy-windows.md): each platform's service, paths and limits.
- [Windows host reference](windows-host.md): paths, configuration, task and limits of a native Windows runner.
- [CLI reference](native-cli.md): commands, structured output and configuration.
- [Runner invites](runner-invites.md): agent invites, issuer delegation refresh and automatic registration.
- [Troubleshooting](troubleshooting.md): what common error messages and symptoms mean, and what to do.
- [Report a problem](support.md): where to report a problem, and what to include.
