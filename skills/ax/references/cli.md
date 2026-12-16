# ax command reference

These examples use the local `ax` executable. Replace example paths and IDs with
values from the active workspace and runner. Consult `--help` for other options.

## Runner discovery and deployment

```sh
ax exec nodes --format json
ax exec nodes --refresh --format json
ax exec info build-node --format json

ax deploy ssh user@build-host --name build-node --plan --format json
ax deploy ssh user@build-host --name build-node --format json
```

`user@build-host` is an SSH destination; `build-node` is the local ax alias.
`--plan` probes without installing. Add `--system` to both deployment commands
when system installation is requested. Cross-platform deployment requires a
compatible trusted `--bundle <manifest>`; do not assume a local Mac executable
can run on Linux. Installation-only mode skips execution provisioning/checks.

Deployment returns top-level `exec_ready` and, after successful verification,
`runner.connectivity`. Errors identify the stage after SSH installation, where
applicable. A direct or relay connection can work; SSH success alone cannot
establish Aster connectivity. Consult `ax deploy ls --format json` to reconcile
an interrupted attempt. Removal is a separate `ax undeploy ssh` operation;
inspect its help and the user's requested removal scope before using it.

The owner retires a deployed runner with `ax admin nodes remove NAME`: it
revokes the runner, also as an issuer, through the profile's other runners and
then removes its saved name, defaults, addresses and SSH pins. A deployment
refused because the saved name or the SSH destination's pin names another
identity names this command. `ax admin nodes rename OLD NEW` renames a saved
node. Both are owner commands; run them only when the user asks.

`nodes` normally reads saved entries and existing broker connection snapshots.
`--refresh` probes targets now. Ordinary listing shows the last `info`, `check` or refresh observation with its age when available; cached readiness is historical. Its check status and connection state are distinct. `platforms` lists the distinct OS and architecture the observed targets report (for example `linux x86_64`); it is `null` when there is no observation. `runner_version` is the ax release the runner reports in its capabilities, `null` for a runner on an older ax.
`info` actively queries a runner and reports target capabilities. A node is the
network peer; a target selects an execution backend/account on that peer.

For a Windows OpenSSH endpoint dispatching commands into WSL Bash, add
`--wsl-dispatcher` to deployment and removal. WSL also requires a Windows-side
keepalive task; see [WSL setup](../../../docs/deploy-windows.md#wsl-runners).

## Submission with attribution

```sh
# Use the actual harness/session; omit unknown metadata.
export AX_HARNESS=codex
export AX_HARNESS_SESSION="$actual_session_id"
export AX_LOCAL_WORKSPACE="$PWD"

# Generate once and retain for this command, including an exact retry.
request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
ax exec run --node build-node --cwd /srv/project \
  --request-id "$request_id" --format json -- /usr/bin/id -u
```

`AX_LOCAL_WORKSPACE` must name an existing absolute local directory. Global
`--harness`, `--harness-version`, `--harness-session` and `--local-workspace`
flags override the corresponding environment values. Use the real harness
name; `codex` is only an example.

Deployed runners save target/cwd defaults. Use `--target <target-id>` to select
another reported target. Set `--cwd` to the actual remote project directory when
running project commands. `--timeout-ms` sets the remote execution deadline;
it is not the harness's tool wait timeout. Omit it when no deadline is required.

The submission receipt contains `job_id`, `target_id`, `request_id`, `node_id`
and `node_name` (null when submitted by ID). Save this receipt. The CLI journals the request before network calls.

## Send a script on stdin

```sh
ax exec run --node build-node --stdin --follow -- bash -s < script.sh
```

`--stdin` captures input to EOF before submission, up to 1 MiB and the target's
advertised limit. Exact retries must supply identical bytes. Nonempty redirected input without the flag is rejected; closed empty pipes
are accepted. An open pipe with no available input is rejected without waiting; use `</dev/null` for no input. This is
bounded job input, not an interactive terminal or file-transfer channel.
A rejection naming a byte limit means the bytes belong on the workspace
channel: use `ax workspace push` (next section), never a larger stdin.

## Workspace transfer

`ax exec info` advertises the runner's `workspace-transfer` adapter. The first
push or pull provisions the policy; the explicit form is:

```sh
ax workspace setup --node build-node
ax workspace push --node build-node --source . --to /srv/project --dry-run
ax workspace push --node build-node --source . --to /srv/project
ax workspace pull --node build-node --from /srv/project --to ./results --dry-run
ax workspace pull --node build-node --from /srv/project --to ./results
ax exec run --node build-node --cwd /srv/project --workspace . -- cargo test
ax workspace status --node build-node TRANSFER_ID --format json
```

The destination must exist and be allowed by the execution grant and local
ceiling. Git-root selection defaults to tracked working-tree files. Untracked
files need `--include`; sensitive names remain excluded unless permitted by an
exact `--allow-sensitive` path. `--exclude` is repeatable. Directory selection
is available with `--directory`. A first push or pull provisions the policy if
setup never ran; dry runs still require it.

A pull flips the roles: `--from` is an absolute path on the runner and `--to`
a local directory that must exist. The runner resolves selection (Git
auto-detect at the source root unless `--git` or `--directory`), and there is
no `--delete`.

Deletion is opt-in. `--delete` removes missing tracked Git paths on the runner;
`--delete-path` removes one explicit source-absent relative path. Beyond those
two flags, push leaves existing runner files alone. The combined run form uses
default selection; push separately for custom selection.

A receiver receipt gates launch. Preserve `--id` on an exact push retry and
`--request-id` on a run retry. A retained completed receipt describes that
operation, not the current contents after later edits. Fetched payload counters
are separate from verified logical bytes and transport overhead. See
[the workspace guide](../../../docs/workspaces.md).

## Recovery and output

```sh
ax exec ls --format json
ax exec ls -a --format json
ax exec status "$job_id"
ax exec output "$job_id"
ax exec output "$job_id" --tail 50
ax exec watch "$job_id" --tail 50
```

`ls` is scoped to the current caller and local workspace; `-a` includes its
other workspaces. It exposes `request_id`, `job`, `origin`, `local_cwd`,
`remote_cwd`, cached state, `exit_code`, `signal`, `duration_ms` and `host`, the
saved name of the node. Exit code, signal and duration come from the last
observed status and are null for a job that was never observed. Use `--refresh`
to update job statuses. An entry with no job reference may be an unconfirmed
submission, not a rejected one.

Follow-up commands resolve unique jobs from the current caller's journal across
local workspaces. Pass `--node` and/or `--target` to disambiguate. For jobs absent
from the journal, supply both explicitly.

`status` prints one line, also when piped. `status --json` prints the full
status with the `job` reference, `state` and exit information. The line has a
fixed shape, with absent fields left out:

```text
job JOB_ID: STATE; exit N; signal N; reason CODE; duration 1.234s; host HOST
```

A job that has not ended reads `still running` (or `still accepted`, `still
starting`) in place of the state. Read the state and exit code from this line
rather than piping the JSON through another program.

`output`, `watch` and `run --follow` print the job's output bytes on the
streams they came from, on a terminal and in a pipe alike. `output` prints one
page from `--cursor` (default 0). When more output may follow, or older output
was not retained, it prints one line on stderr such as
`job JOB_ID: more output may follow; next cursor 42`; continue with
`--cursor 42`. Check terminal status as well as the end of output. `watch`
follows until terminal and retained output is drained; `wait` is its alias.
Use `--cursor` to resume. Interrupted watching does not cancel execution.

`--tail N` on `output`, `watch` and `run --follow` prints only the last N
lines, then one closing line on stdout in the same shape as `status`. `watch`
and `run --follow` hold the lines until the job ends or `--output-idle`
returns; an idle return reads
`job JOB_ID: output idle; still running; next cursor N; host HOST`. `--tail`
cannot be combined with `--cursor` or a structured format.

Pass `--json` when a caller needs the page structure. `output --json` returns
`chunks`, `next_cursor` and `eof`, and each chunk's `bytes` is base64.
`watch --json` and `run --follow --json` emit NDJSON events rather than a
single JSON document. For bounded harness calls, submit first, then query
status and output or resume watching. Preserve the job reference across calls.

To cancel a specific job when intended:

```sh
ax exec cancel "$job_id" --format json
```

## MCP alternative

`ax mcp --allow exec-submit` starts the existing stdio execution tools.
Cancellation requires `--allow exec-cancel`. Pass workspace/session origin on
each submission when sharing one server across projects; its startup directory
is otherwise the default. MCP submit requires an explicit target and remote cwd.
Deployment remains a CLI operation.

## Local agent registration and pickup

```sh
# Run from the agent's workspace inside Claude Code to attach this conversation.
ax agent setup --name assistant --workspace /absolute/path
ax agent list
ax send reviewer "Please check the result" # same machine
ax send other-host/reviewer "Please check the result"
# From any directory on the recipient's host, as the notice gives it:
ax messages fetch MESSAGE_ID
ax messages inbox --format json
ax reply MESSAGE_ID 'Here is the result'
```

Setup preserves identity and handles Git exclusion for `agent.ax.toml`. Inspect
its session status: registration alone does not establish attachment. Fetch and
reply act as the mailbox on this host the message was delivered to, so they need
no workspace or mailbox flag. Fetch returns the retained message and marks
pickup as delivered. It prints the sender, the reply command and the text, also
when stdout is piped; `--format json` gives the full message and status. Repeated fetch is safe; inbox inspection does not mark pickup.
Fetch/inbox show the authenticated sender name, key and node, and a reply command.
Both JSON outputs use compact `{message, receipt}` objects; inbox returns an array.
Reply preserves the conversation and checks the original sender key even if its
name has been reused. No return host alias is needed. Owner-authored messages have
no reply mailbox. Reply lookup does not record pickup.
Delivery is distinct from completed work. Claude may hold/refuse notifications;
ax does not repeatedly prompt a busy agent, and starts a session only for a
mailbox with session launching enabled (below).

To correct an accidental assignment:

```sh
ax agent move assistant --workspace /correct/path
# Or remove it when intended; history and keys remain.
ax agent remove assistant
```

If `agent.ax.toml` was deleted, repeat setup with the same name and explicit
workspace to recover its retained key. Move preserves that identity and inbox,
clears the old binding and attaches the current Claude session when available.
A move that would detach another reachable session requires `--takeover`; the
same session may move its own mailbox without it. A hook-adapter mailbox
requires `--takeover` to move across workspaces.
Repeat an interrupted move/remove with the same arguments to finish cleanup.
Remove releases the name and workspace; later setup creates a fresh identity.
Remove leaves the harness rules and the Codex trust entry ax wrote; once no
other agent of the same harness uses the workspace it lists them with how to
remove them (`Left in place:` lines, `left_in_place` in JSON).

Session launching lets mail from a listed sender start the mailbox's harness
when no session is live. It is off until the owner runs
`ax admin processing enable NAME` on the owner machine, or
`ax admin processing enable HOST/NAME` for a mailbox on a deployed host. Enable applies the senders the workspace's
`agent.ax.toml` lists under `[[agents.NAME.allowed_senders]]`: `kind = "agent"`
with `key = { node = "<hex>", agent = "<hex>" }`, taken from `node` and `id`
under `[agents.NAME]` in the sender's `agent.ax.toml`, or `kind = "owner"` with
`key = "<owner-root-hex>"`. An empty list admits nobody; rerun enable after
editing it. `ax admin processing show [HOST/]NAME` prints the effective list
and a `Session launching:` line saying whether this host can launch now or why
not (on macOS this needs the account's login session). `disable` turns
launching off and keeps the list; `stop [--cancel-run]` suppresses further
attempts. `enable --executable PATH` launches that program; otherwise a launch
runs the launcher `ax agent setup` recorded from the agent's own session, and
otherwise the `claude`/`codex` on the launch PATH (`Launch executable:` in
`show`, `launch_executable` in JSON). A recorded launcher that is gone holds
the launch; `--executable ''` clears a configured one. Each launch starts a
new session by default, which never becomes the mailbox's session: resuming
replays the earlier conversation as input every time, which is costly. The
owner can choose `enable --session resume` (resume the previous session, a new
one when it is gone, and keep a launched session as the mailbox's) or
`--session resume-only`; `--session fresh` restores the default
(`Launched session:` in `show`, `session` in JSON). `enable --model NAME`
passes a model to launched sessions as one argument (`--model` for Claude
Code, Codex and the opencode hook, which takes `provider/model`); `--model ''`
clears it (`Model:` in `show`, `model` in JSON). An omitted flag
keeps the stored value. The harness's own permission settings
govern the launched session: for a Claude mailbox, enable adds
`Bash(ax messages fetch:*)`, `Bash(ax messages inbox:*)`,
`Bash(ax messages status:*)` and `Bash(ax reply:*)` to the workspace's
`.claude/settings.local.json` (reported as `claude_permissions`, with `added`
listing the rules this run added), which Claude
honours only in a workspace it already trusts. `ax agent setup` and
`ax agent move` write the same rules for a Claude agent, reported the same way;
`ax messages retry` and `watch` still ask, and further rules such as
`Bash(ax messages:*)` go in the same file. For a Codex agent or mailbox the same
commands write `prefix_rule` lines for `ax messages fetch` and `ax reply` to
`.codex/rules/ax.rules` (reported as `codex_permissions`, with `trust` saying
whether `$CODEX_HOME/config.toml` trusts the workspace, which Codex requires;
when it does not, they add the trust entry there and report
`written: true`, leaving an entry the user set to another level alone).
For an opencode agent or mailbox they add shell `allow` rules for
`ax messages fetch *` and `ax reply *` to `.opencode/opencode.jsonc`
(reported as `opencode_permissions`; a file with comments is left untouched).
opencode is served by the executable-hook adapter ax ships: the
owner registers it once per host with `ax agent adapters install opencode
[--opencode PATH]` as the service's account and restarts the ax service; the
hook names its own launch program, so `--executable` does not apply to it.
`ax messages fetch` and `ax reply` never start the ax service.

Multiple agents can share a workspace in `agent.ax.toml`. When needed, name the
sending local agent with `--from NAME` on `send` (the recipient stays the first
argument), and your own mailbox with `--agent NAME` on `messages inbox` and
`messages status`. `messages fetch` and `reply` accept `--agent` and `--from`
too, but find the mailbox from the message ID without them. Setup accepts
`--harness` and defaults a new name to `<directory>-<harness>`. `--takeover` explicitly
replaces another reachable session attached to the same mailbox.

### Discover and contact a running session

```sh
ax agent sessions --format json
ax agent sessions localhost --format json
ax admin send
ax send
ax send --host localhost --session SESSION_UUID --harness claude --message "Hello"
ax send --host buildbox --session SESSION_UUID --harness codex --message "Hello" --from sender
ax send --host buildbox --harness codex --destination-workspace /srv/project --message "Hello"
ax admin status
ax admin status MESSAGE_ID --format json
ax admin status --all
ax admin cancel MESSAGE_ID
```

The no-argument forms require a terminal. `ax admin send` uses the owner identity
from any directory; `ax send` requires a selected workspace agent. Neither switches
authority automatically. Owner messages have no agent reply mailbox and create no
workspace selection. Owner sends use the same destination flags under
`ax admin send`. The message retains its original author and ID throughout recovery.
Discovery JSON includes host IDs/aliases,
exact harness/session/workspace targets, mailbox mappings, ambiguous mailbox names
and diagnostics. Only hosts with running supported sessions appear in the picker.
Human tables fit the terminal width; search still matches full workspace, session
and mailbox text. Local home paths may display as `~`; remote paths are not
abbreviated using the sender's home. Short IDs appear only to distinguish rows
that would otherwise look identical. Grouped discovery warnings point to the JSON
command for full details, including underlying RPC diagnostics.
The explicit session form and picker use the same daemon-owned signed-message
path. `--workspace` selects the sender workspace; the destination workspace comes
from discovery. The explicit `--destination-workspace` form selects a logical
recipient without live session discovery and requires host/harness. Do not combine
it with `--session`. The durable address is host/harness/workspace; current session
IDs are attachments. Named mailbox destinations bind once at the receiving node;
replies use the original agent key.

The sender stores the message before forwarding. Offline destinations retry for
three days with exponential connection backoff capped around five minutes and
immediate forwarding on peer connection. Host acceptance ends forwarding; the
receiving daemon then owns agent notification and pickup. Closing the sending CLI
does not stop this work. Only recipient fetch establishes delivered-to-agent.

`ax admin status` lists outstanding local message records; `--all` adds terminal
records and an ID selects detail. Terminal covers cancelled, fetched and
answered forwarded messages (final reply or explicit no-further-action), so
the default list stays bounded by work that still needs attention.
`ax admin cancel ID` is repeatable. Human/JSON
output distinguishes destination acceptance from pickup and cancellation pending
from confirmed cancellation. Already picked-up messages cannot be cancelled.
Expiry stops new forwarding but does not prove non-delivery after a lost receipt.
