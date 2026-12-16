# Where jobs run

Your client submits jobs and checks on them. The runner starts each process,
supervises it and keeps its result. When you close the client, the runner
carries on supervising the job.

## Client and runner responsibilities

| Component | Responsibility |
| --- | --- |
| Client CLI | Submit commands, list local history and retrieve remote status/output. |
| Client connection broker | Keep the client's authenticated endpoint and pooled connections alive between calls. |
| Runner service | Authorize requests and provide job status and retained output. |
| Job supervisor | Track the process and its descendants independently of the calling session. |

The CLI starts its local broker when it needs one. You do not need to keep a
connection process running in the foreground, or a shell waiting loop for each
runner.

`ax exec nodes` lists your saved runners and the broker's existing connections
to them. Add `--refresh` to check that each runner is reachable and ready to
run jobs, within ten seconds in total. `ax exec info <name>` queries one runner
directly and reports whether its connection is direct or relayed.

## How runners connect

ax talks to a runner over one peer connection built on QUIC, encrypted with
TLS 1.3. Each machine holds an Ed25519 identity key; the keys authenticate
every connection and prove which node you are talking to. Commands, job
status, transfers and agent messages all travel on this connection. No SSH
session carries them, and there is no VPN to configure.

The transport is the Aster runtime on Iroh. It pools connections between
calls, so a submission does not wait for a handshake, and it reaches a runner
behind NAT without any inbound ports opened on your network. The connection is
peer-to-peer either way: traffic flows straight between the two machines when
they can reach each other directly, and when they cannot, it still travels
encrypted from one endpoint to the other — anything in between only forwards
ciphertext it cannot read. The two machines hold the only keys that decrypt
it. `ax exec info <name>` reports which path a runner is on; both paths are
the same encrypted peer connection.

Most calls open from your client toward the runner. Workspace pushes work the
other way around: the runner dials back to your client to fetch the files.
See [how transfer moves bytes](../workspaces.md) for when that matters.

## Disconnect and return

A job runs only after the runner has accepted the request. Once accepted, the
job can continue while the client is offline. Reconnect to read its recorded
state and retained output with the same job ID.

On Linux with systemd and on macOS with launchd, jobs run under separate job
services, so restarting the runner API does not by itself stop them. A host
reboot can stop running work. If you do not know how a job ended, or lost its
outcome, reconcile it before you run it again.

The local job journal belongs to the client identity that submitted the jobs.
It stays on that client and is not copied to your other devices. Output is
read from the runner. A status cached while you were offline is an earlier
observation.

## Execution hosts

A runner can be Linux with systemd and cgroup v2, macOS with launchd, or native
Windows with the host's job-object supervisor. A client can submit to any of
them. SSH deployment installs a compatible local binary, a verified signed
download or a native bundle.

| Runner | Containment, cancellation and permissions | What a job survives |
| --- | --- | --- |
| Linux with systemd | Each job runs in a supervised cgroup. Cancellation signals the cgroup, including descendants | A restart of the runner API. A host reboot can stop it |
| macOS with launchd | Process-group cancellation. Jobs have their user's OS permissions | A restart of the runner API. A host reboot can stop it |
| Native Windows | A kill-on-close Job Object holds the job's processes, without Linux's cgroup containment. Jobs have their user's OS permissions | A restart of the host process, through a detached supervisor that keeps the job observable. Not a reboot or logoff |

On Windows, WSL uses the Linux backend for jobs.

You deploy a native Windows host from a Linux or macOS owner machine.
Deployment writes the host's private configuration, its enrollment and its
root-signed Exec grant, then starts its logon task. See
[Windows runners](../deploy-windows.md#native-windows). A native Windows host
serves messaging and Exec. Workspace transfer is not available there. Its
`open` profile is not a sandbox.

<!-- src: crates/aster-exec/src/linux_supervisor.rs (cgroup signalling); docs/security.md (macOS process-group cancellation); crates/ax-messaging/src/messaging/execution/windows (job-object supervisor and cancellation); crates/ax/src/host/windows.rs (composition); crates/ax/src/deploy/bootstrap/windows.rs (deployment provisioning) -->

## What the runner needs

The runner must already have the tools your command uses. An ordinary
submission does not copy project files. To copy them before the job starts,
push them with [workspace file transfer](../workspaces.md). ax does not
translate paths, and it does not move a process to another machine when its
runner goes offline.

## Next

Continue with [running ax as a service](hosting.md), or read
[jobs and results](../tasks-and-results.md) for job states, output and
cancellation.
