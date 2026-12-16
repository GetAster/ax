# Jobs and results

Every remote command you submit gets a request ID. Once the runner accepts it,
it also gets a job ID. Use the job ID to return to the same job, including after
your terminal or agent session has ended.

## Find your work

```sh
ax exec ls --refresh
ax exec ls -a --format json
```

`ax exec ls` lists the jobs your client submitted from the current local
workspace. It selects them by your caller identity, which is the ax identity
your client uses. `-a` adds that identity's jobs from your other workspaces.
The list includes retained completed jobs, and submissions whose acceptance
has not yet been confirmed.

Without `--refresh`, the list shows the last status ax saw for each job. If a
refresh fails, ax keeps that saved status and reports the error. When you need
a specific job's current state, use `ax exec status`.

The table shows each job's host by the name you saved for it, its state, and
the exit code and duration from the last status ax saw. A job ax has not yet
observed shows `-` in those columns. The JSON list gives each job's request ID,
runner, job and target IDs, original command, local workspace and remote
working directory, with `exit_code`, `signal`, `duration_ms` and the saved
`host` name. It also shows the
harness and session labels when the caller supplied them. This journal is kept
on your client. The runner keeps the job's state and output.

## Job states

| State | Meaning |
| --- | --- |
| `accepted` | The runner accepted the request. |
| `starting` | The runner is preparing the process. |
| `running` | The supervisor recorded the process as running. |
| `succeeded` | The process exited successfully. |
| `failed` | Execution failed; inspect the exit code, signal, reason and output. |
| `cancelled` | The runner recorded cancellation as the final outcome. |
| `timed_out` | The execution deadline ended the attempt. |
| `lost` | The supervisor could not establish a reliable final outcome. |

Your local list can also show `submission_unconfirmed`. This means the client
has no record that the runner accepted the request, but the command may already
have reached the runner. Find out what happened to it before you start another
copy. A `lost` job also needs investigation before you run the command again.

## Recover output

Set `job_id` from the submission receipt or from the JSON job list. If the job
is recorded once in your journal, ax looks up its runner and target for you:

```sh
ax exec status "$job_id"
ax exec watch "$job_id"
```

If the same job ID appears more than once, add `--host`, `--target` or both to
pick the job. For a job that is not in this caller's journal, supply both.

`status` prints one line with the job ID, its state, the exit code or signal,
the reason code, how long it ran and the host:

```text
job 3f6c0e2a-…: failed; exit 3; reason nonzero_exit; duration 12.408s; host buildbox
```

A job that has not finished reads `still running` and has no exit code or
duration yet. `status --json` prints the full status.

`watch` prints the stdout and stderr the runner has kept, then follows the job
until it reaches a final state and all output has been read. `wait` is an alias
for `watch`. Pressing Ctrl-C stops the local watch and leaves the remote job
running.

To read one bounded page of output instead, use:

```sh
ax exec output "$job_id"
```

`output` writes the job's stdout and stderr to your stdout and stderr, whether
or not they are piped. When the page does not reach the end of the output, it
adds one line on stderr that gives the cursor to continue from:

```text
job 3f6c0e2a-…: more output may follow; next cursor 256
```

Run the command again with `--cursor 256` to read the next page. If the runner
has dropped older output, the line names the first sequence it still holds.
Reaching the end of the output does not tell you how the job ended, so check
its final status too.

To read only the end of the output, pass `--tail` with a number of lines:

```sh
ax exec output "$job_id" --tail 50
ax exec watch "$job_id" --tail 50
```

`output --tail` prints the last 50 lines the runner has kept. `watch --tail`
waits for the job to finish and then prints its last 50 lines; `run --follow
--tail 50` does the same for a job you submit. Each ends with one line in the
same shape as `status`, so you can read the outcome from the last line. When
`--output-idle` ends the wait first, that line reads
`job 3f6c0e2a-…: output idle; still running; next cursor 256; host buildbox`.

Pass `--json` when a program needs the page structure. The page contains
`chunks`, `next_cursor`, `eof` and `truncated`, and each chunk's bytes are
base64-encoded. `--tail` prints lines of text and cannot be combined with
`--json` or `--cursor`.

### Output limits and retention

The runner limits how much output it captures and how long it keeps it. Run
`ax exec info buildbox` to see a runner's limits. New deployments keep output
for one day and request identities for seven days. Collect any output you need
to keep longer.

Output limits apply only to captured stdout and stderr. They do not reserve
disk space and do not limit files the command writes. Overall disk limits
belong to the host's operating system or filesystem.

## Retry a submission safely

For work you may need to retry, choose a UUID before you submit and pass it
with `--request-id`. The CLI records the exact request before it contacts the
runner.

If the submission times out or you lose the response:

1. Check the journal with `ax exec ls`.
2. Submit again with the same UUID, unchanged arguments, and, if you used
   `--stdin`, identical stdin bytes.
3. If the request was already accepted, you get the existing job back.

The CLI rejects a retry with changed arguments. It also rejects a retry after
the original request-retention window has passed. In that case, find out what
happened to the original job before you decide whether to start new work.

A fresh UUID means a new request. You do not need one to reconnect to an
existing job or to pick it up from a new harness session.

## Stop the intended job

```sh
ax exec cancel "$job_id"
ax exec status "$job_id"
```

On the Linux backend, cancellation stops the job's supervised cgroup, including
every process it started. You do not need to find the processes by matching
their command names. After you cancel, check that the job reached a final
state.

## Waiting and execution deadlines

When a harness tool call times out or you interrupt a watch, only the client
stops waiting and the job carries on. To put a deadline on the execution itself,
pass `--timeout-ms` to `ax exec run`. Jobs have no deadline unless you set one
or the host's policy imposes one.

Quiet output does not by itself mean a job has hung, and a failed connection
does not mean the process stopped.

## Next

[Where jobs run](guides/devices-and-sync.md) explains what the client and the
runner each do when a connection drops and you return.
[Use ax from an agent](harness-integration.md) shows how a harness keeps track
of jobs across calls.
