# CLI reference

Install ax first: see [Install ax](guides/install.md). Use `ax --help` or
`ax <command> --help` for exact options. Start with
[your first remote job](guides/first-task.md) for setup and a complete example.

The local connection broker keeps authenticated connections warm between calls.
It starts automatically when a command needs a connection.

## Exec commands

| Command | What it does |
| --- | --- |
| `ax exec run` | Submit an exact executable and its arguments, with no implicit shell. |
| `ax exec status` | Recover a job's status as one line. |
| `ax exec output` | Print retained output from a sequence cursor, or its last lines with `--tail`. |
| `ax exec watch` | Follow output and status until the job ends, resuming at a cursor. `ax exec wait` is an alias. |
| `ax exec cancel` | Request cancellation. Check `status` to confirm the job has ended. |
| `ax exec ls` | List jobs recorded locally for this caller. `ax exec list` is an alias. |
| `ax exec nodes` | List the saved nodes in the selected profile. |
| `ax exec info` | Inspect a node and its authorized execution targets without launching a job. |
| `ax exec alias` | Save a local name for a node ID. |
| `ax exec targets` | Discover the authorized targets on a node. |
| `ax exec check` | Check that one target is ready, without launching a job. |
| `ax exec capabilities` | Inspect a target's effective execution guarantees. |
| `ax exec whoami` | Print the profile's caller node ID without generating a key. |
| `ax exec daemon` | Report the status of the local connection broker, or stop or restart it. |

## Submit and recover jobs

For a configured runner, use its saved name and keep the submission receipt:

```sh
ax exec run --host build-host --cwd /srv/project --format json -- bash scripts/check.sh
ax exec status "$job_id"
ax exec output "$job_id"
ax exec wait "$job_id"
ax exec cancel "$job_id"
```

Submission returns `request_id`, `node_id`, `node_name`, `target_id` and
`job_id` immediately. `node_name` is null when you supplied a node ID instead of
a saved name.

`ax exec run` takes these options:

| Option | Effect |
| --- | --- |
| `--host NODE` | The runner, as a node ID or saved name. |
| `--target TARGET` | The remote target name. |
| `--cwd DIR` | The directory on the runner that the command starts in. |
| `--execution-profile PROFILE` | The execution profile the target applies. |
| `--request-id UUID` | A request UUID you choose. An exact retry reuses it. |
| `--workspace DIR` | Copy this local directory to the runner before submitting. See [Workspace files](#workspace-files). |
| `--stdin` | Read standard input to EOF and include it in the request. See [Send stdin](#send-stdin). |
| `--timeout-ms MS` | An execution deadline in milliseconds, enforced with a hard kill. |
| `--follow` | Follow output until the job ends. By default submission returns immediately. |
| `--output-idle DURATION` | Stop waiting after this long without new output. The job keeps running. |
| `--tail N` | With `--follow` or `--output-idle`, print only the last N output lines and a closing status line when the wait ends. See [Read the last lines](#read-the-last-lines). |
| `--detach` | Return immediately. This is already the default, and the flag is kept for compatibility. |
| `--on-behalf-of FILE` | Submit under another principal's grant, using this action chain file. |
| `--principal KEY` | The principal (64 hex characters) that the action chain is rooted at. |
| `--print-request-digest` | Print the request digest that an action chain can bind, then exit without submitting. Pass the same `--request-id` when you submit. |

`status`, `output`, `watch` (`wait`) and `cancel` look the job up in the
selected caller's local journal, across all local working directories, when its
ID is unique there. Use `--host`, `--target` or both to choose between matches.
For a job that is not in the journal, supply both.

`run --follow` follows output until the job ends. If the retained output window
has already dropped bytes that the stream never delivered, the follow says
where output resumes and carries on. The gap is not an error.

Without a format option, stdout and stderr carry the remote command's bytes and
nothing else: no receipt and no routine state messages. This holds when stdout
is piped as well. Failures keep their exit status and diagnostics. Use
`--format json` to see the submission and state events. To recover a job after
interrupting a raw follow, use `ax exec ls`.

For errors reported by ax itself, authentication and permission refusals exit
with code 4; an unavailable connection or an expired RPC deadline exits with
code 5. A deadline or lost connection does not prove that a submitted job failed
or never started. Keep its request ID and recover its status before submitting
again. `run --follow` and `watch` also pass through a remote command's exit code,
which may itself be 4 or 5. The process exit code alone cannot distinguish those
cases; use `--format json` and check the error details for `remote_job_exit_code`.

`ax exec status` prints one line, on a terminal and when piped. The fields come
in a fixed order, and a field the job does not have is left out:

```text
job JOB_ID: STATE; exit N; signal N; reason CODE; duration 1.234s; host HOST
```

The state is the job state name. A job that has not finished reads
`still running` (or `still accepted`, `still starting`). The duration runs from
the start of the process, or from acceptance if it never started, to the end
of the job. The host is the name you saved for the node, or the node ID. Pass
`--json` to get the full status record.

`ax exec output` writes one page of output to stdout and stderr. Job output
escapes terminal controls when displayed on a terminal. Redirected streams
preserve the decoded bytes. When the page does not reach the end of the job's output, or the runner
has dropped output before the cursor, it adds one line on stderr, such as
`job JOB_ID: more output may follow; next cursor 42` or
`job JOB_ID: output before sequence 7 was not retained`. Pass `--json` to get
the page with base64 chunk bytes.

### Read the last lines

`--tail N` on `output`, `watch` and `run --follow` prints only the last N lines
of output, each on the stream it came from, followed by one closing line on
stdout in the same shape as `status`:

```sh
ax exec output "$job_id" --tail 50
ax exec watch "$job_id" --tail 50
ax exec run --host build-host --follow --tail 50 -- bash scripts/check.sh
```

`watch` and `run --follow` keep the last N lines and print them when the job
ends. When `--output-idle` ends the wait first, the closing line reads
`job JOB_ID: output idle; still running; next cursor N; host HOST`. A watch on a
job that has already finished reads only the end of its retained output. Lines
are split on newline bytes, and a final line without a newline counts as a
line. The exit status is the same as without `--tail`. `--tail` cannot be
combined with `--cursor`, `--json` or `--format`.

### Return on output silence

`--output-idle` on `run`, `watch` or `wait` returns after an interval without new
stdout or stderr. On `run` it implies `--follow`:

```sh
ax exec run --host build-host --output-idle 2m -- bash scripts/check.sh
ax exec wait "$job_id" --cursor 42 --output-idle 30s --format json
```

- A duration is a positive whole number with `ms`, `s`, `m` or `h`. A bare
  number means seconds.
- Retained history is drained before the idle interval starts. New bytes on
  either stream reset the interval, including partial lines. State changes do
  not reset it.
- When the interval ends, ax takes one fresh snapshot of output and status. It
  checks whether the job has finished or has output still in flight. If the
  output at the cursor was evicted, it reports that instead of claiming
  inactivity. The same snapshot runs when an idle watch stream is established
  or reconnects, so a quiet job still returns after a dropped connection.
- Connection and authorization failures remain errors.
- An idle return leaves the job running and exits zero. It tells you why this
  wait ended, not whether the command succeeded.
- In raw mode, ax reports the job ID, state and next cursor on stderr. With
  `--tail`, the closing line on stdout reports them instead. In
  structured mode it adds a `wait_return` event with `return_reason`
  (`output_idle` or `terminal`), `job`, `state` and `next_cursor`. To wait
  again, resume the same job at that cursor.
- `--timeout-ms` limits remote execution separately. `--output-idle` never
  cancels the job.

Linux runners with the `push-watch` adapter send output and state changes as
they happen, over the existing connection. Older runners poll. After upgrading
the client, run `ax exec daemon restart`.

### Connection loss and completion

After a brief connection loss, ax resumes the same job from the last output
cursor it received. If recovery fails, use `ax exec watch "$job_id"`. Do not
resubmit. Cancelling a local wait leaves the remote job running.

Only a recorded terminal state and complete retained output show that a job has
finished. An output-idle return shows neither that the job finished nor that it
hung.

### Retrying an uncertain submission

Before contacting the target, ax writes the request ID, the exact request and
the local working directory to its journal. Detached and structured submissions
also print the request ID before sending. A raw followed submission prints it
only if submission fails.

If you are unsure whether a submission arrived, repeat the exact command with
its original `--request-id`. A retry with changed arguments is rejected. If the
runner's acceptance was already saved locally, ax returns the same job reference
without contacting the runner.

You may resend an unresolved request only within the request-retention window
that the server originally advertised, less a safety margin. After that,
reconcile the original execution before starting more work.

## Send stdin

```sh
ax exec run --host build-host --stdin --follow -- bash -s < scripts/check.sh
printf 'hello\n' | ax exec run --host build-host --stdin --follow -- /bin/cat
```

`--stdin` reads input to EOF before submission. Input is limited to 1 MiB and to
the runner's advertised `max_stdin_bytes`. An oversized input fails before
submission. The bytes become part of the saved request, which cannot change, so
an exact retry must provide the same input. There is no interactive stdin
stream after submission. To move files larger than this limit, use
[workspace transfer](workspaces.md).

Without `--stdin`, ax checks what is attached to standard input:

| Standard input | Result |
| --- | --- |
| Redirected input that is not empty | Rejected |
| An open pipe with no input available | Rejected |
| A closed, empty pipe or `/dev/null` | Accepted without waiting |

Use `</dev/null` when a harness intends no input.

## List local jobs

```sh
ax exec ls
ax exec list
ax exec ls -a
ax exec ls --all --refresh
ax exec ls --json
```

By default, `ax exec ls` shows jobs submitted from the exact canonical local
directory you run it in. This is the **local submission directory**. It is not
the remote `--cwd`, and subdirectories are not included. `-a` or `--all`
includes every local directory for the selected profile's caller node. Another
caller's jobs are never included.

The list includes submissions made through this ax CLI and its MCP submit tool. It
does not include unrecorded jobs submitted by other software. Rows show retained
completed jobs and unconfirmed submissions, newest first, with the host's saved
name, command, recorded state, exit code, duration and age. Exit code and
duration come from the last status ax saw and show `-` for a job it has not
observed. Structured rows keep the `node` ID and add `exit_code`, `signal`,
`duration_ms` and `host`, which is null when the node has no saved name.

Status comes from a local cache by default, and `status` and `wait` calls update
that cache. `--refresh` asks the hosts for current status within a total
network budget of ten seconds. If a host is unavailable, its cached rows stay.
JSON output includes observation timestamps and refresh errors.

## Inspect a node

```sh
ax exec info "$node_id"
ax exec alias build-host "$node_id"
ax exec info build-host
ax exec info build-host --format json
```

`ax exec info` reads the node's authorized targets and capabilities. It shows the
node ID, the local alias when you used one, and for each target its ID,
OS and architecture, runner version, execution account, environment, profiles
and their guarantees, adapters, limits, retention and backend readiness. The
`Runner version:` line shows the ax release the runner reports, or `unknown`
when the runner does not report one. Human output names profile details and
shows readable byte sizes and durations.

It also takes a snapshot of the broker's current RPC connection path: the direct
UDP address or relay URL, the connection state and the round-trip time. A relay
does not expose the remote peer's IP address.

This is information about execution capability, not a hardware inventory, and
it never launches a job. If one target's capabilities cannot be read, the result
includes that failure. If ax cannot discover the node's targets at all, the
command returns an error. The whole lookup has a fifteen-second budget.

### Aliases

`ax exec alias NAME NODE` saves a local name for a node ID. Aliases belong to
the selected operator profile, and they work wherever a command accepts
`--host`. Saving an alias does not enroll a caller, grant access, choose a target
or change network addresses. ax rejects an alias that already names a different
node. SSH deployment saves the alias and the connection configuration together.
`ax admin nodes rename OLD NEW` renames a saved node, and `ax admin nodes remove
NAME` retires a deployed runner and removes its saved names. See
[Retire or rename a runner](ssh-deployment.md#retire-or-rename-a-runner).

## List saved nodes

```sh
ax exec nodes
ax exec nodes --refresh
ax exec nodes --format csv
```

`ax exec nodes` lists the selected profile's saved aliases and the nodes with
configured direct addresses. Several aliases for the same node share one row.
This is a list of known nodes. It does not discover nodes on the network or
prove permission to execute. Use `ax exec info <ID-or-name>` for target details.

By default the command reads only local data. It does not dial nodes or generate
an identity. It reads current connection snapshots from a broker that is already
running, and the last saved `info`, `check` or node-refresh observation for this
profile. If no broker is running, there are no pooled connections to report. A
broker that does not respond is reported as unknown rather than offline.

The human table has these columns:

| Column | Shows |
| --- | --- |
| `NAME` | The saved aliases for the node. |
| `NODE ID` | The node ID, abbreviated. Structured output keeps the full ID. |
| `CHECK` | The result of the target probe. A node never checked shows `unchecked`. |
| `CONNECTION` | The broker's connection state, with the route when connected. |
| `REMOTE` | The remote address or relay URL. |
| `READINESS` | Whether a target reports a ready backend, with the age of a cached result. A node never checked shows `unknown`. |
| `PLATFORM` | Each distinct platform the observed targets report, as OS and architecture, for example `linux x86_64` or `macos aarch64`. A target with a non-native execution environment has the environment appended. |
| `VERSION` | The ax release each runner reports in its Exec capabilities. Distinct values are joined. |
| `TARGETS` | The number of targets. |

`PLATFORM` and `VERSION` come from the same observation as readiness. In
structured output they are `platforms` and `runner_version`, and they show `-`
(`null`) when there is no observation. A runner on an older ax shows `-` in
`VERSION`. `ax exec info` shows the same version on its `Runner version:` line.

Cached results carry `freshness: cached`, `observed_at_ms` and
`observation_age_ms`. JSON, CSV and TSV output also include target counts,
observation timestamps, freshness and errors. Node rows add `connection_state`,
`transport`, `remote_address`, `relay_url`, `rtt_ms`,
`connection_observed_at_ms` and `connection_error`. `info` groups these under
`connection`.

### Refresh and readiness

`--refresh` queries the authorized targets and capabilities within a total
network budget of ten seconds, and at most three seconds per node.

- `reachable` means the target query succeeded. `ready` means at least one
  authorized target reports a ready backend. Denials, unavailable connections
  and other errors are reported separately.
- If some capability lookups fail, readiness stays unknown unless another target
  is ready.
- Nodes skipped after the budget runs out keep any cached observation and are
  not labelled as freshly checked.
- A failed check replaces earlier readiness with an unknown result.
- A single-target `check` records `checked_target_id`. It can show that target
  is ready, but it cannot give whole-node target counts or show that every other
  target is unavailable.
- Cached observations never grant access.

A connection snapshot records the transport state at that moment. `--refresh`
checks whether the node answers now. Paths can change after a snapshot.

## Structured output

Every command that returns structured results accepts the global `--format`
option, before or after the subcommand. The values are `json`, `csv`, `tsv` and
`pretty`. When stdout is not a terminal, `json` is the default, and `pretty`
keeps the human-readable layout. `exec status`, `exec output`, `exec watch` and
`exec run --follow` are the exception: they print the one-line status or the
job's output as text unless you pass a format. `--json` is shorthand for `--format json`. Use
only one format option at a time.

```sh
ax exec info build-host --format json
ax exec ls --all --format csv
ax exec targets --host build-host --format tsv
ax profile list --format json
```

- JSON keeps each command's result shape.
- CSV and TSV start with a header row. A top-level array produces one row per
  item, and a top-level object produces one row. Nested objects and arrays stay
  as JSON inside properly quoted cells, so commas, tabs, quotes and newlines
  survive. The `targets` column of `info` carries its full array of targets and
  capabilities. An empty job list still prints its column headers.
- Scalar values use their JSON text, except that strings are written as plain
  cell text. An absent field is empty, and null is written as `null`.

`wait`, `watch` and `run --follow` stream NDJSON when JSON is selected. CSV and
TSV streams use one `event,data` header (tab-separated for TSV) and put the
complete event as JSON in `data`.

A followed submission starts with a `submitted` event. In structured modes,
output bytes keep Exec's base64 encoding. When the retained window has moved past
the stream's cursor, an `output_truncated` event carries `dropped_before`, the
first sequence the stream can still deliver. Without a format option, following
keeps the raw stdout and stderr behavior.

Diagnostics stay on stderr. Shell completions and the MCP protocol keep their
own wire formats.

## Metrics, tracing and operational logs

The ax CLI, the broker and the embedded execution host enable Aster's
OpenTelemetry (`otel`) instrumentation and the shared `aster-otel` pipeline. Standard RPC metrics and
spans use that pipeline. Exec service and broker operational events use
structured `tracing` logs. Audit records still go through the durable audit
outbox, which accepts and delivers them. Remote stdout and stderr stay in
retained job output, outside the operational logs.

Export is opt-in. For an OTLP HTTP/protobuf collector:

```sh
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
export OTEL_TRACES_EXPORTER=otlp
export OTEL_METRICS_EXPORTER=otlp
export OTEL_LOGS_EXPORTER=otlp
ax exec info build-host
```

To collect server telemetry, set the same variables in the runner's service
environment. The default service name is `ax`, and `OTEL_SERVICE_NAME` overrides
it. A running local broker reads these settings when it starts, so restart it
after changing them. It keeps writing operational stderr to its protected
`daemon.log`.

| Variable | Effect |
| --- | --- |
| `ASTER_LOG` | Sets tracing filter directives. |
| `ASTER_LOG_STDERR=0` | Disables the stderr sink. |
| `OTEL_SDK_DISABLED=true` | Disables the OTel pipeline. |

A one-shot command hides routine transport bookkeeping: node clock startup,
connection races while Aster Docs synchronizes, and handler shutdown. The host service and `daemon.log` keep
these lines. `ASTER_LOG=warn,aster=info,ax=info` shows them again.

Collector exporters default to none, so ordinary local commands need no
collector. ax opens no additional HTTP listener for metrics. The pipeline starts
before Tokio starts, and flushes and shuts down after Tokio stops.

## Local identity and storage

ax keeps its state in `~/.ax` by default. `--home` or `AX_HOME` overrides it.
`--profile` or `AX_PROFILE` selects an operator profile. ax does not import an
existing Aster identity automatically.

ax's Aster keystore uses the `ax` keychain service by default. That is the
macOS Keychain or Windows Credential Manager where supported, and protected
root-key files on headless hosts. `AX_KEYSTORE=os|file` selects the backend, and
`AX_KEYRING_SERVICE` overrides the service namespace. Node keys and enrollment
credential files use Aster's existing protected-file mechanisms.

The caller journal is local, in a private directory with private files. It can
contain sensitive arguments and action chains, so do not synchronize it as job
history.

Execution history is a Turso database at
`~/.ax/exec-jobs/<profile>/jobs.sqlite3`. The connection broker keeps it open.
When the broker is stopped, local history commands can open it briefly. Requests
are written before submission, and SQL indexes cover caller, workspace and job
lookup. There is no full-text index.

Upgrading starts a fresh execution history, and earlier job records are not
imported. You can still address a job missing from local history with its job
ID, node and target. Node observations and deployment provenance keep their
existing storage.

## Credential scopes before registration

A host can opt in with `credential_scopes: true` in its local ceiling. Core Exec
defaults to false. ax deployment turns it on for new runners and keeps the
existing setting on existing ones. `ax deploy ssh HOST --credential-scopes
true|false` changes it explicitly.

With it on, the embedded Exec service can authorize a directly enrolled caller
before that caller has an Exec grant. It reads these exact scopes from the
caller's current verified credential or registration:

| Scope | Permits |
| --- | --- |
| `aster.exec.discover` | discover |
| `aster.exec.submit` | submit |
| `aster.exec.status` | status |
| `aster.exec.output` | output |
| `aster.exec.watch` | watch |
| `aster.exec.cancel` | cancel |
| `aster.exec` | all six, within the host's configured local ceiling |

Each `aster.exec.<operation>` scope permits only the operation it names, and
only `aster.exec` permits all six. A scope written as plain `exec`, without the
`aster.` prefix, grants no execution permission.

- Root-authored grant policy always takes precedence. A grant that is revoked,
  expired, deleted or unavailable never falls back to scopes.
- Registration claims replace the credential's claims, so promoting a caller
  before its Exec grant arrives keeps its scoped access. A registration that
  narrows the scopes takes effect on the next call.
- Deployment configures the runner's issuer and observation access.
  `ax enroll invite --node NAME` creates a persistent agent invite, and refreshes
  the runner's issuer delegation first when it would not cover the invite. The
  ax broker on the owner machine promotes agents that redeemed an invite to
  root registrations every hour, and the enrollment commands review and
  promote by hand. See [runner invites](runner-invites.md).

## Runner setup

Use `ax deploy ssh HOST --name NAME` to install and configure a runner. It saves
the target and cwd defaults for `ax exec run`, and an explicit `--target` or
`--cwd` overrides them. Deployment installs for the SSH user by default. Add
`--system` for a machine-wide Linux installation.

The connection broker requires Unix, so a full deployment runs from Linux or
macOS. The supervised execution backend uses systemd on Linux, launchd on macOS,
or the native Windows host's job-object supervisor. For a Windows host,
deployment provisions its enrollment, its top-level transport facts (the same
names the Unix host uses, plus the `peer_transport` mode value) and the
root-signed Exec grant, then verifies a `cmd.exe` job. See
[where jobs run](guides/devices-and-sync.md), the
[SSH deployment reference](ssh-deployment.md) and the
[Windows host reference](windows-host.md) for configuration paths.

Use the `key`, `profile`, `enroll` and `trust` commands when you provision
identities and trust by hand. `ax exec setup` checks Linux installation paths, and
`ax serve --config <FILE>` starts the runner API.

## Harness provenance

CLI and MCP submissions can record the harness, its version, the session and the
local workspace with each job. An exact retry keeps the original origin. See
[harness integration](harness-integration.md) for flags, environment variables,
per-call MCP context and deployment history.

## Workspace files

ax provides `ax workspace setup`, `push`, `pull` and `status`, and
`ax exec run --workspace`. See [Workspace file transfer](workspaces.md) for
selection, preview, verification and retry behavior. `--local-workspace` records
harness provenance only. It never enables file transfer.

## Next steps

- [Jobs and results](tasks-and-results.md) explains job states, retries and
  cancellation.
- [SSH deployment](ssh-deployment.md): install, upgrade and remove runners.
