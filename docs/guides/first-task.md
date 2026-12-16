# Your first remote job

In this guide you deploy ax to a machine you can reach over SSH, start a command
on it, close your terminal, and then get the command's result back.

You need:

- an [installed ax client](install.md) on your **client machine**, where you
  run every command below;
- a Linux runner with systemd and cgroup v2;
- an existing non-root SSH account on that runner.

Replace `user@build-host` with your SSH destination. `buildbox` is the name ax
saves for the runner on your client.

## 1. Deploy the runner

First ask for the installation plan, then deploy:

```sh
ax deploy ssh user@build-host --name buildbox --plan
ax deploy ssh user@build-host --name buildbox
```

Deployment installs ax under the SSH user's account and configures the service
and access. It then runs a supervised command to check that the runner can
execute jobs. A successful installation over SSH does not show that ax itself
can reach the runner, so deployment also checks ax's own connection to it. In
JSON output, a runner that is ready reports `exec_ready: true`. Your SSH
configuration and host-key checks still apply during deployment.

A signed release client downloads the matching runner binary for you. To deploy
an unpublished version or deploy offline, see
[Deploy from a bundle](#deploy-from-a-bundle). To deploy to a native Windows
host, see [Deploy to native Windows](#deploy-to-native-windows).

Check the saved runner:

```sh
ax exec info buildbox
```

The output shows the execution account, the target, whether the runner is
ready, and whether your client connects to it directly or through a relay. Jobs
run with the SSH account's permissions.

## 2. Run a command and watch it

Submit a short command that prints output, and follow it:

```sh
ax exec run --host buildbox --follow -- \
  /bin/sh -c 'printf "started\n"; sleep 10; printf "finished\n"'
```

`--follow` keeps the command attached to your terminal. You see `started`, then
`finished` about ten seconds later. ax prints the command's output and nothing
else, and it exits with the command's exit status. If the command fails, ax also
prints an error on stderr that names the job and how it ended.

To see how the job ended, add `--tail 20`. ax then waits for the job to end,
prints the last 20 lines of output, and closes with one line that gives the job
ID, its state, the exit code or signal, the reason, how long it ran and the
host:

```sh
ax exec run --host buildbox --follow --tail 20 -- \
  /bin/sh -c 'printf "started\n"; sleep 10; printf "finished\n"'
```

<!-- src: crates/ax/src/exec/handlers.rs (raw follow, --tail closing line, terminal_outcome); crates/ax/src/exec/text.rs (status_line) -->

The job ID is how you return to this job. Save the one from the closing line in
a shell variable:

```sh
job_id='<job ID from the closing line>'
```

Pressing Ctrl-C stops watching but leaves the job running. Run
`ax exec watch "$job_id"` to return to it.

Without `--follow`, `ax exec run` returns as soon as the job is submitted,
before the command finishes. It prints a receipt that lists `request_id`,
`node_id`, `node_name`, `target_id` and `job_id`.

## 3. Close the client and find the job again

The runner carries on with the command whether or not your terminal stays open.
You can close the terminal now and come back later.

To come back, open a terminal in the same local project directory and list its
jobs:

```sh
ax exec ls --refresh
```

From a different local directory, use `ax exec ls -a --refresh` to include jobs
from your other workspaces. The list includes retained completed jobs, so a
fast command is still there after it finishes.

If you did not keep the job ID, `ax exec ls --format json` shows it. Set
`job_id`, then check the job and read its output. You need only the job ID,
because the local journal records which runner and target it belongs to:

```sh
ax exec status "$job_id"
ax exec output "$job_id" --tail 20
ax exec watch "$job_id"
```

`status` prints one line with the job's state, exit code, reason, duration and
host. In this example it reads `succeeded` with `exit 0`. `output --tail 20`
prints the last 20 lines the runner kept, then the same status line. `watch`
prints all the output the runner kept as text and follows the job until it
ends. Ctrl-C stops watching, and the same command takes you back to the job.

## 4. Run your own work

Choose a directory and an executable that already exist on the runner:

```sh
ax exec run --host buildbox --cwd /srv/project -- bash scripts/check.sh
```

`--cwd` is a directory on the runner. Deployment does not copy your local
project or scripts there. Without `--cwd`, a deployed runner starts the command
in its saved default directory, normally the job account's home.

ax passes the arguments after `--` to the executable exactly as you typed them.
When you need shell syntax, call a shell explicitly, as the first example does.

## Cancel a job

To stop work, cancel its job ID and then check the result:

```sh
ax exec cancel "$job_id"
ax exec status "$job_id"
```

A cancellation can take time to reach a final outcome. A client timeout or a
quiet output stream does not mean the command stopped.

## Deploy from a bundle

To deploy an unpublished version, or to deploy offline when the runner binary
for another platform is not already cached, first
[prepare a bundle](../ssh-deployment.md#artifacts-and-verification). Then add
`--bundle ./ax-runner-bundle/manifest.json` to both deployment commands in
step 1.

## Deploy to native Windows

Run the deployment for a native Windows destination from a **Linux or macOS
owner machine**:

```sh
ax deploy ssh user@windows-host --name buildbox --bundle ./ax-windows-bundle/manifest.json
ax exec run --host buildbox --follow -- cmd.exe /C echo Hello
```

Deployment generates the host's identity, writes its complete private
configuration, and registers and starts its logon task. It then runs an
authenticated `cmd.exe` command to check the host. After that, you can run
native Windows jobs on it with the saved name.

From a Windows owner machine you can use only `--plan` and `--install-only`,
because the Exec client broker runs only on Unix. See
[Windows runners](../deploy-windows.md#native-windows) and the
[Windows host reference](../windows-host.md).

<!-- src: crates/ax/src/deploy/handlers.rs (owner refusal, Windows stage orchestration); crates/ax/src/deploy/bootstrap/windows.rs (authenticated diagnostic); crates/ax/src/deploy/provision/windows.rs (host identity and configuration) -->

## Next

[Give your agent the ax skill](../harness-integration.md#agent-skill) so it can
submit and recover jobs itself, or read
[Jobs and results](../tasks-and-results.md) for job states, retries and output
recovery.
