<!-- status: [lab] -->
# Why ax exec

`ax exec` gives each remote command a job ID, and the job keeps running after the caller has gone. The runner accepts the request, then supervises the process and its descendants. It records the outcome and keeps the output. If your client stops waiting, closes its terminal or loses its session, the job carries on, and you can come back to it by its ID.

<!-- src: crates/ax/src/exec/jobs.rs (submission and local journal); crates/aster-exec-contract/src/lib.rs:210 (job states); crates/aster-exec/src/linux_supervisor.rs (Linux supervision); docs/guides/devices-and-sync.md -->

## Failures a job ID removes

| Failure | Without a job ID | With ax exec |
| --- | --- | --- |
| A wait loop matches its own process name | Shells keep spinning after the work is done. One session found two shells from a 36-hour-old wait loop still stuck | `ax exec watch` follows the recorded job, so no `pgrep` or `pkill` loop is needed |
| A cleanup command matches the controlling shell | The remote shell dies, the command chain stops, and the command's own exit status is lost | `ax exec cancel "$job_id"` reaches one supervised job, and `ax exec status` confirms the terminal state |
| The SSH connection times out | The client knows only that it stopped waiting. The remote outcome is unknown, and it may be unclear whether the runner accepted the command at all | Once the runner has accepted the job, it keeps running there. If you are unsure whether it was accepted, check the saved request ID before you retry |
| A tool displays only part of a long log | The agent reruns the command or reads a partial file | `ax exec output --tail 50` prints the end of the retained log with the job's outcome. Without `--tail`, `ax exec output` reads the log page by page from a cursor |
| The agent session ends | The next session does not know what was run | The local journal keeps the request and job IDs, the command, the remote working directory, and the harness and session labels the caller supplied |
| The submission reply is lost | A blind retry can run the command twice | The CLI saves the request before sending it. Retry with the same `--request-id` and unchanged arguments |
| A command is quiet | Silence is read as a hang, or a hang is read as progress | Status, timestamps and retained output record what happened, but they do not prove progress. Set an execution deadline with `--timeout-ms` when you submit, and cancel the job with `ax exec cancel` when you decide to stop it |

<!-- src: docs/tasks-and-results.md (states, output cursors, exact retry and cancellation); crates/ax/src/exec/jobs.rs -->

## Jobs across sessions

A submission creates two IDs. The request ID names the request the client saved before it contacted the runner, and that request never changes. The job ID names the job the runner accepted. Status, output and cancellation all use the job ID. The receipt also carries the target ID and the runner name.

<!-- src: crates/ax/src/exec/jobs.rs (request reservation before network calls); crates/aster-exec-contract/src/lib.rs (JobRefV1 and status); docs/tasks-and-results.md -->

The local journal records the request, job and target IDs, the executable and argument array, the remote working directory and the local workspace. It also keeps the harness and session labels the caller supplied. A later session that uses the same client identity can list and recover the job instead of guessing ownership from process names.

<!-- src: crates/ax/src/exec/jobs.rs (local_cwd and origin fields); crates/ax/src/origin.rs (caller-reported provenance, never authorization); docs/harness-integration.md -->

The entry below comes from one of our own jobs. Your IDs and workspace will differ.

```sh
ax exec ls -a --format json | jq '
  .[] | select(.job.job_id == "e222c08a-3be8-499b-adfe-18737cabb544") |
  {request_id, job_id: .job.job_id, state, executable, argv,
   harness: .origin.harness, session: .origin.session_id}'
```

```json
{
  "request_id": "b24f540e-7e85-4fc4-b060-4f507d55fe0d",
  "job_id": "e222c08a-3be8-499b-adfe-18737cabb544",
  "state": "succeeded",
  "executable": "/bin/echo",
  "argv": [
    "ax-docs-attribution"
  ],
  "harness": "claude",
  "session": null
}
```

The harness label is there because the submission supplied `--harness claude`. A session label appears when the caller supplies `--harness-session`. Both labels come from the caller. They do not grant access.

<!-- src: crates/ax/src/origin.rs (labels are caller-reported and never used for authorization); docs/harness-integration.md -->

`ax exec ls` lists your jobs in this workspace. `-a` adds your jobs from other workspaces. `--refresh` asks the runner for the current status. It gives up after ten seconds, and if it fails, the list keeps the last known status.

<!-- src: crates/ax/src/exec/jobs.rs (list selection and refresh deadline); docs/tasks-and-results.md -->

```sh
ax exec ls --refresh
ax exec ls -a --format json
ax exec status "$job_id"
ax exec watch "$job_id"
ax exec output "$job_id" --tail 50
```

`status` prints one line with the job's state, exit code or signal, reason code, how long it ran and the host. These two lines come from jobs in one of our own trials:

```text
job ae17e83b-0647-4885-8ea1-fcc7f5a6458b: succeeded; exit 0; reason exited; duration 0.007s; host buildbox
job 810baf65-a946-48f3-97e6-0053ff90ef6e: failed; exit 3; reason nonzero_exit; duration 0.006s; host buildbox
```

<!-- src: crates/ax/src/exec/text.rs (status_line); crates/ax/src/exec/handlers.rs (status command); trial jobs on a Linux runner, 2026-11-13 -->

`watch` prints the retained output as text and keeps following until the job ends and the output runs out. Ctrl-C stops the local watch and leaves the remote job running. `output --tail 50` prints the last 50 lines the runner has kept, then the same one-line status. Without `--tail`, `output` prints one page of output. When more output may follow, it says so on stderr and gives the next cursor, and `--cursor` with that number continues without repeating output you have read. Scripts that need the structured page or the full status record can add `--json`.

<!-- src: docs/tasks-and-results.md (watch, output, tail and cursor); crates/ax/src/exec/text.rs (page_notice, read_tail); crates/ax/src/exec/handlers.rs (output_tail) -->

If you are unsure whether a submission was accepted, retry the original request with the same `--request-id` and unchanged arguments. If you used `--stdin`, send the same stdin bytes. The CLI rejects a retry whose arguments have changed, and it rejects a retry after the request-retention window has passed. New work needs a fresh request ID.

<!-- src: docs/tasks-and-results.md (retry a submission safely); crates/ax/src/exec/jobs.rs (reservation horizon) -->

## Cancel the right job

A cancel names the job ID that submission returned. You do not write a process-name pattern, so the cancel cannot hit another session's shell or the client that sent it.

<!-- src: crates/ax/src/exec/jobs.rs (cancel by job reference); crates/aster-exec/src/linux_supervisor.rs (per-job cgroup signalling) -->

```sh
ax exec cancel "$job_id"
ax exec status "$job_id" --json | jq '{state, signal, reason_code}'
```

```json
{
  "state": "cancelled",
  "signal": 9,
  "reason_code": "cancelled"
}
```

In this run the job was still running when the cancel was sent, and it reached its terminal state a few seconds later. A cancel does not stop the job instantly. A client timeout or quiet output does not mean the command stopped either, so check the status after you cancel.

<!-- src: docs/tasks-and-results.md (stop the intended job); docs/guides/first-task.md (cancellation can take time); real cancellation run on the documentation machine -->

On Linux, cancellation signals the job's supervised cgroup, including its descendants. On macOS, it signals the command's process group. A command that moves its descendants into a different session can escape that group.

<!-- src: crates/aster-exec/src/linux_supervisor.rs (cgroup signalling); docs/security.md:105 (macOS process-group cancellation and its limit); crates/aster-exec/src/macos_runtime.rs -->

## What survives

- An accepted job carries on while the client is offline. Reconnect and read its recorded state and retained output with the same job ID.
- Accepted jobs keep running through a restart of the runner service on Linux with systemd and on macOS with launchd.
- A new deployment keeps a job's output for one day and its request ID for seven days. [Jobs and results](../tasks-and-results.md#recover-output) explains retention and how to check a runner's limits.
- Your client keeps a journal of the jobs it submitted, grouped by local workspace, and `-a` lists the jobs from its other workspaces. The journal stays on that client.

To find out what each platform does when the host reboots, read [Where jobs run](devices-and-sync.md). The [security model](../security.md) describes which account a job runs as and what it can reach.

<!-- src: docs/guides/devices-and-sync.md:23 (disconnect and return; restart and reboot boundaries); docs/tasks-and-results.md:76 (output and request retention); docs/security.md (open profile, user and system installations) -->

## Try it

[Your first remote job](first-task.md) deploys a runner, submits a command, closes the client, then recovers the result. [Agent prompts](agent-prompts.md) has prompts for auditing your past sessions, finding runners, recovering jobs and messaging.

<!-- src: docs/guides/first-task.md; docs/guides/agent-prompts.md; docs/guides/devices-and-sync.md -->
