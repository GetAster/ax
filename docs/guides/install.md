# Install ax

## Install the client

Install ax on the machine where you or your agent submits commands. The
install instructions are published at
[downloads.getaster.now/ax/](https://downloads.getaster.now/ax/).

You do not install ax on the runner by hand. When you deploy a runner, ax
copies a compatible binary to it over SSH and configures its service.

The client's connection broker runs only on Unix, so deploy runners and
submit jobs from Linux or macOS. The setup guide uses a Linux runner with
systemd and cgroup v2. See [where jobs run](devices-and-sync.md) for what the
client and the runner each do.

<!-- src: crates/ax/src/deploy/handlers.rs (deployment requires a Unix owner machine because the Exec client broker is Unix-only); crates/ax/src/exec/jobs.rs:31 (Exec client requires Unix) -->

## Which binary a runner gets

A deployment uses one of three binaries: a copy of the client's own binary
when the platforms match, a signed release download, or an offline bundle.
[SSH deployment](../ssh-deployment.md#artifacts-and-verification) explains how
it chooses.

## Next

The installer also installs the ax agent skill for Claude Code and Codex, as
[Use ax from an agent](../harness-integration.md#agent-skill) describes.
Continue with [your first remote job](first-task.md).
