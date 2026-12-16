# Run ax as a service

SSH deployment sets the runner up as a service, so it accepts commands without
an open SSH session. The service and the job supervisors use the same ax
executable. Each job supervisor is separate from the service's API, so
restarting the API does not stop jobs that are running.

## User installation

User mode is the default:

```sh
ax deploy ssh user@build-host --name buildbox
```

The runner service and its jobs run as that SSH user.

On Linux, inspect the service and its logs on the runner with:

```sh
systemctl --user status ax.service
journalctl --user -u ax.service
```

For the user service to start at boot, the user needs a working user manager
and lingering enabled. Deployment reports this as `boot_enabled`. If it
reports false, an administrator may need to enable lingering for the job
account.

On macOS, inspect the user service with:

```sh
launchctl print user/$(id -u)/dev.getaster.ax.host
```

The logs are `~/.local/state/ax/host.stdout.log` and `host.stderr.log`.
Deployment registers the service to start when the user logs in.

## System installation

For a machine-wide Linux service, add `--system`. Deployment then needs root
access or noninteractive sudo:

```sh
ax deploy ssh user@build-host --name buildbox --system
```

The API runs as `ax-service-user`. A privileged helper launches each job as
the SSH account, or as the non-root account you select with `--run-as`. A
system installation does not make ordinary jobs run as root.

On the runner:

```sh
systemctl status ax.service ax-helper.service
journalctl -u ax.service -u ax-helper.service
```

## Upgrade or remove

To upgrade, repeat the deployment with the compatible binary or bundle you
want. The installer keeps the runner's identities and owner settings and
checks that the service is ready. If you deploy the same artifact again, the
installer reconciles the installation without changing the installed bytes.

Removal is a separate operation. Start with its plan, and check the scope it
selects and the running jobs it reports. See
[remove an installation](../ssh-deployment.md#remove-an-installation).

## Next

For configuration paths, activation checks and detailed behavior, use the
[SSH deployment reference](../ssh-deployment.md). For permissions, read
[access and execution accounts](identity-and-access.md).
