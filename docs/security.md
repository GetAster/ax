# Security model

ax gives an authorized client permission to run commands as a configured OS
account. Its security depends on both the runner's access policy and that
account's permissions. The `open` execution profile inherits the account's
filesystem and network access. It is not a sandbox.

This page describes the current implementation. The privileged process controls
apply to Linux system installations. User installations have a different trust
boundary, which has [its own section](#user-installations-trust-the-runner-account).

ax keeps four identities distinct: the node identity that authenticates a
transport connection, the agent identity that signs messages, the owner
identity that signs grants and credentials, and the OS account that runs a job.
Permission to send messages does not grant permission to execute commands.
[Access and execution accounts](guides/identity-and-access.md) describes each
one.

## Identity and permission are separate checks

Aster authenticates the connecting device using its node identity and checks
whether it is admitted under the runner's trusted root. Knowing a runner's
address or saving its name does not grant access.

ax then checks permission for the requested execution operation. There are
two ways a caller can hold that permission:

- An owner-written Exec grant. When one exists, it takes precedence.
- The execution permissions in the caller's verified credential or
  registration, for a caller without an owner-written grant.

The second path is off in the core Exec configuration. Runners deployed by ax
turn it on, unless `--credential-scopes false` was selected at deploy time.
Redeploying with `--credential-scopes true|false` changes the setting
explicitly. Otherwise an existing runner keeps its setting. A native Windows
host always runs with this path off, so callers there need an owner-written
grant, as the [Windows host reference](windows-host.md#identity-separation)
describes.
See [runner invites](runner-invites.md) for both paths.

Both paths are bounded by the runner's local policy, including its enabled
operations, execution profiles and limits.

ax also checks who owns a job before it allows access to the job's status,
output or cancellation. A caller's permission to submit work does not by
itself give it access to another caller's job. Harness and session labels are bookkeeping
supplied by the caller. They do not establish identity or grant permissions.

Revocation uses the owner's enrollment and execution records. A runner must
receive a changed record before it can enforce the change. Removing an SSH key
alone does not revoke an ax identity. See
[access and execution accounts](guides/identity-and-access.md) and
[runner invites](runner-invites.md).

## System installations separate privileged work from commands

A Linux system installation uses three roles:

| Role | OS permissions | Responsibility |
| --- | --- | --- |
| Network service | Dedicated `ax-service-user` account | Authenticate callers, check policy and handle requests. |
| Helper and job supervisor | Root | Create supervised jobs, apply their configured identity and manage their lifetime. |
| Job command | Configured non-root account | Run the requested executable and arguments. |

The helper and supervisor are privileged, trusted parts of ax. These controls
keep their administrative permissions out of ordinary job commands:

- **Check the local caller.** The helper asks the OS which Unix user opened its
  control connection and accepts only the configured service user. Knowing the
  socket's pathname is not enough to gain access. The check trusts the service
  account. It does not prove which executable that account is running.
- **Protect control sockets and files.** The helper requires root-owned
  directories that other accounts cannot modify, and checks their parent
  directories the same way. Job control sockets are private to root. An
  unprivileged account therefore cannot replace a control path with its own
  socket or a symbolic link.
- **Keep administrative commands fixed.** Requests cannot supply arbitrary
  systemd options or select arbitrary control paths. Jobs use validated IDs and
  a fixed service template. Administrative subprocesses have a cleared
  environment.
- **Drop privileges before touching the job's directory.** Before entering the
  requested working directory or executing the command, the child process adopts
  the job account's supplementary groups, group ID and user ID. A directory that
  this account cannot enter does not become accessible because the supervisor
  started as root.

Commands are submitted as an executable and an argument list. ax adds no
implicit shell. A caller can request a shell explicitly when its execution
policy permits it.

## User installations trust the runner account

In user mode, the network service and job commands run as the same OS account.
No privileged helper switches between accounts. An authorized command has that
account's access, including access to the runner's keys and state. Private file
permissions protect against other accounts. They cannot isolate processes that
run as the same account.

If work should have different permissions from your personal account, deploy
the runner under a dedicated account. Inspect the selected account with
`ax exec info`. [Service installation](guides/hosting.md) describes the two
modes.

## Sudo on Linux is an explicit owner choice

Jobs normally run with `no_new_privs`, which stops a job gaining privileges
through programs such as sudo. The owner can enable `allow_sudo` to let jobs use
the job account's existing sudo rights. ax does not add sudoers permissions or
supply a password.

If that account has unrestricted passwordless sudo, an authorized job can
become root. That is administrative access, which the owner enables
deliberately. See [allow sudo in jobs](deploy-linux.md#allow-sudo-in-linux-jobs).

## macOS user jobs

Mac jobs go through the same grant, caller and job-ownership checks. The
supervisor and the job command run as the installed user, with that account's
normal OS permissions. Those include its ability to invoke sudo. ax does not
grant sudo access or provide passwords. Unlike the Linux backend, this backend
cannot enforce `allow_sudo: false`, so it rejects an explicit false setting.

### Supervision and cancellation on macOS

Each launchd supervisor outlives the API process and retains the job's output
and status. For each active job, one lifetime helper leads the job command's
process group. The two watch each other:

- If the supervisor dies, the helper force-stops the group.
- If the helper dies, the supervisor stops the group and records that
  supervision was lost.

Killing both ax processes at the same moment is outside this mechanism.

Cancellation and deadlines signal the job command's process group. A command that
moves its descendants into a different session can escape that group. The
backend reports its capability as `process_group_best_effort`, and does not
promise cgroup containment.

When the Mac backend cannot enforce a configured CPU, memory, process-count or
file-size limit, it rejects the limit. The normal output-size limit still
applies.

## File transfers and resource limits

Receiving files requires two permissions: workspace write, and permission for
the execution destination. The runner rejects destinations that overlap its
private workspace state. The transfer holds directory handles and checks file
identities. Replacing a checked path with a symbolic link therefore cannot
silently redirect writes to another location.

Execution requests, input, retained output and concurrent output watches all
have bounds. Job resource limits depend on the runner's configuration and
backend. They do not reserve disk space for everything a command might create.

### Receiver cleanup

ax keeps at most 32 idle receiver objects, and evicts the least recently used.
Each receiver owns database connections, so evicting an unused one releases
them. Active transfers keep their receivers, and those do not count toward the
idle allowance. A full idle cache does not refuse work.

A finished transfer is removed from the in-memory map of active transfers even
if saving its outcome fails. Observers already watching it receive that
failure, and ax does not claim that a successful result was retained. The
transferred files and the durable operation records stay in place.

## Verification and scope

These controls cannot confine a command that the owner has deliberately given
root access.
They do not isolate an `open` job from other work under the same OS account.
Protect the owner's keys, and give runner accounts the OS permissions their
work requires.

## Next steps

- [Access and execution accounts](guides/identity-and-access.md): the
  identities, accounts and owner policy that these checks rely on.
- [Runner invites](runner-invites.md): let other identities use a runner.
- [SSH deployment](ssh-deployment.md): install a runner and set
  `allow_sudo`.
