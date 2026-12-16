# Install ax over SSH

Deployment uses your existing OpenSSH connection to install ax on the runner. It detects the remote platform, picks the matching ax binary, and registers ax's execution-host service.

```sh
ax deploy ssh build-host --plan
ax deploy ssh user@host
ax deploy ssh user@host --system
```

By default, ax installs for the SSH user. `--system` installs machine-wide on Linux, through a root SSH account or noninteractive `sudo`.

SSH aliases from your OpenSSH configuration work directly. Host-key checking follows that configuration and is never disabled. These options adjust the SSH connection:

| Option | Effect |
| --- | --- |
| `-p PORT` | SSH port. |
| `-i KEY` | SSH identity file. |
| `-J JUMP` | SSH jump destination. |
| `-F CONFIG` | SSH config file. |
| `--interactive` | Permit SSH's terminal authentication prompts. Key and agent authentication is the default. |
| `--ssh-bin FILE` | The OpenSSH executable to use. The default is `ssh`. |
| `--timeout SECONDS` | Bound each SSH probe or installation operation. The default is 120 seconds. |

## Platforms

The steps on this page apply to every runner. Each platform's service, paths and limits have their own page:

| Runner | Backend | Page |
| --- | --- | --- |
| Linux | systemd with cgroup v2 | [Linux runners](deploy-linux.md) |
| macOS | a user launchd manager | [macOS runners](deploy-macos.md) |
| Native Windows | the host's job-object supervisor | [Windows runners](deploy-windows.md#native-windows) |
| WSL | the Linux backend | [Windows runners](deploy-windows.md#wsl-runners) |

Copying a CLI binary to a machine does not by itself give you a working runner. Check the deployment's `exec_ready` result, or run `ax exec info <host>`.

## Set up a runner

Linux and macOS user installations include runner setup:

```sh
ax deploy ssh user@build-host --name build
ax exec run --host build -- /usr/bin/id -u
```

Deployment configures the service, authorizes the deploying caller, saves the runner name and defaults, and checks a diagnostic job.

In user mode, the service and its jobs both run as the SSH account. System mode separates the service account from the job account. If you log in over SSH as root, choose a non-root job account with `--run-as ACCOUNT`. `--system` does not give jobs root access implicitly.

`--install-only` transfers and registers ax without provisioning it. Use it for a host you maintain by hand.

## Progress and output

Human output shows the current installation step. If a step is still running after 15 seconds, ax says so, and repeats the reminder every 30 seconds. `--quiet` hides progress. JSON, CSV and TSV output keep progress hidden and return only the final structured result.

`--plan` probes the platform and selects the binary it would install. It installs nothing and creates no credentials. It does not check every provisioning prerequisite.

## Artifacts and verification

Without `--bundle`, the installer transfers its own executable when the runner's OS, architecture and ABI match. For another published platform, a signed release CLI downloads its own release version for that platform on the source machine, verifies it, and transfers it over SSH. The runner needs no access to the download site, and only the requested platform is downloaded.

Verified downloads are kept under `AX_HOME/cache/deploy` and work offline. Each reuse verifies the signature and the executable again. `--plan` can fill this cache without installing anything.

The source executable must match its own entry in that release's signed manifest. Unpublished versions and unsupported platforms require `--bundle`. Deployment never substitutes the latest version.

### Prepare an offline bundle

1. Install ax on a machine that matches the target platform.
2. Package that binary into a bundle.
3. Transfer the bundle to the deploying machine and pass its manifest to the deployment.

```sh
ax deploy bundle --out ./ax-linux-bundle
# Transfer this bundle to the deploying machine, then:
ax deploy ssh build-host --bundle ./ax-linux-bundle/manifest.json
```

A bundle is an executable plus a JSON manifest that records its OS, architecture, ABI, version, size and SHA-256. A bundle is not a signed release, so you decide whether to trust it.

The deploying machine checks the manifest bytes, that the paths stay inside the bundle directory, and the executable's native format and CPU. The host then verifies the size, the SHA-256, `ax --version` and the deployment protocol before activating the new release.

### Platform checks

- CPU names are normalized to `x86_64` and `aarch64`. Detection covers Apple Silicon under Rosetta and Windows on ARM.
- Linux GNU builds need a host with glibc. `musl-static` builds must have no dynamic ELF interpreter.
- ax runs the staged binary before changing the launcher, to catch loader, glibc and CRT problems.
- A universal Mach-O binary is rejected. Provide one build per architecture.
- On Windows, ax sends a short encoded PowerShell loader and frames the installer on stdin, which avoids `cmd.exe` command-line limits. Binary transfer uses no PTY.

## Installation locations and upgrades

| Scope/platform | Launcher | Versioned executable |
| --- | --- | --- |
| User Linux/macOS | `~/.local/bin/ax` | `~/.local/share/ax/versions/<SHA256>/ax` |
| System Linux | `/usr/local/bin/ax` | `/usr/local/share/ax/versions/<SHA256>/ax` |
| User Windows | `%LOCALAPPDATA%\ax\bin\ax.cmd` | `%LOCALAPPDATA%\ax\versions\<SHA256>\ax.exe` |

Add the launcher directory to PATH where needed. ax never edits shell startup files. Windows uses a launcher plus an atomic release pointer, so an upgrade works while the old executable is open.

For a user installation on Linux or macOS, the existing home, installation and service ancestor directories must be real directories owned by the SSH account, with no group or other write permission. `~/.local/bin` may be group-writable. If a directory fails this check, the error names the path and the correction needed. ax still makes its own `ax` and `versions` directories private automatically.

### How an upgrade replaces the release

Installations into the same destination directory run one at a time. ax stages and verifies the bytes before it changes the launcher or the release pointer. Repeating an identical installation reconciles the existing release.

Each install keeps the release it selected and the one it replaced. Older checksum-named release directories and launcher backups are pruned, so the previous release stays available until the next update. There is no rollback command. Identities, credentials and job databases are preserved.

`ax update` on the deployed host switches the version directory the same way a redeploy does, and records the update locally. The service definitions and supervisor scripts call the `bin/ax` launcher, so a restarted service starts the installed release. A running service keeps its current release until it restarts.

Runner provisioning restarts the API when it installs a changed issuer delegation. A delegation the runner receives later with an invite takes effect without a restart. Job services are separate. On macOS, provisioning also reloads the API when the host service definition has changed. On Linux, `--install-only` leaves a running service on its previous binary until an explicit restart or a reboot. Neither path restarts running jobs.

### Existing launchers and interrupted installs

An unmanaged launcher is refused by default. `--replace` permits ax to back up and replace a regular executable, a launcher or a supported symlink. Directories and unsafe managed paths are still refused. On Windows, move an existing unmanaged `ax.exe` yourself.

After a lost connection, run the same deployment again to reconcile activation. A POSIX lock left behind by an external SIGKILL needs inspection before you remove it. The installer does not guess which lock is stale.

## Readiness checks

Units only start when their configuration file is present. The result reports registration and enablement separately from configuration and execution readiness.

On Linux and macOS, bootstrap reports `exec_ready: true` only after two checks pass: the authenticated capabilities call, and a `/usr/bin/id -u` job whose retained stdout matches the UID of the selected job account. The job's request ID is saved before submission, so an ambiguous attempt is reconciled under that same ID. Native Windows reports `exec_ready: true` only after the same authenticated checks with a `cmd.exe` diagnostic whose retained stdout matches the issued token (see [Native Windows](deploy-windows.md#native-windows)).

If the earlier diagnostic reached a known terminal outcome, a later deployment may run a fresh one. If its outcome was lost, it must be reconciled first. Diagnostic jobs appear in local job history with their harness origin. `--install-only` responses keep `exec_ready: false`.

Ordinary provisioning checks Aster enrollment, policy synchronization, an authenticated caller RPC, and a diagnostic job with retained output. `runner.connectivity` records the RPC path the caller used, its address or relay URL, the round-trip time and when it was observed. A working relay counts as connectivity, and a direct path is not required.

The check uses the established Aster connection, so the caller needs no inbound listening port. Reconnecting reloads the profile's saved direct addresses, so a runner restart can publish a new UDP port without restarting the client broker.

### When a readiness check fails

If installation succeeds but an Aster check fails, the command fails. It reports the stage (`aster_enrollment`, `aster_policy_sync` or `aster_rpc`) with `ssh_succeeded: true`, `installed: true` and `exec_ready: false`. Deployment history keeps the same details.

SSH can work while UDP or relay traffic is blocked. Network errors suggest checking firewall rules, relay access, trust and the runner's logs. An Exec authorization denial is still reported as a denial. The installation stays in place, so you can diagnose it and retry safely. `--plan` and `--install-only` skip these readiness checks.

Deployed runners also serve persistent agent invites. See [runner invites](runner-invites.md). The `open` execution profile inherits the job account's access and is not a filesystem or network sandbox. The [security model](security.md) explains what it does and does not isolate.

## Standalone trust, state and renewal

### Trust and policy

Bootstrap reuses or creates the selected profile's root, using ax's Aster keystore, a persistent caller key and an enrollment credential file. ax does not adopt an existing, unrelated policy namespace automatically. Use a fresh profile for this workflow.

The host's private node key stays on the host. Signed Exec grants are published through Aster Docs, and the host holds only a read capability for that policy.

Deployment writes no policy read ticket, on Linux, macOS or Windows. An earlier deployment may have left a ticket beside the host credential (`policy.ticket`) in a standalone configuration. Redeploying migrates that ticket. Any other retained ticket is refused, and the error names the field.

Retained policy lets the host start while the deploying caller is offline. Policy updates and revocations still depend on synchronization.

Before publishing, bootstrap reconciles the target's current root grant. It refuses to continue over a revocation or an owner-policy conflict. It does not re-author the cached grants of other hosts.

### Agent invites

Deployment also provisions a bounded issuer delegation and observation-write access for the runner. Only the saved deploying caller can request an invite:

```sh
ax enroll invite --node build-host --format json
```

The invite ticket is a bearer secret until it is spent or expires. You issue invites explicitly, and deployment creates none.

The `agent` profile issues persistent credentials with `aster.exec`, through a single-use invite valid for 15 minutes. Newly provisioned runners let credential scopes authorize Exec, within the local ceiling. Existing runners keep their setting, and `--credential-scopes true|false` changes it explicitly. The ax broker on the owner machine registers agents that redeemed an invite with the root in an hourly pass, so their access does not expire. See [automatic promotion](runner-invites.md#automatic-promotion).

### Credential lifetime and renewal

Caller and host credentials start with a seven-day lifetime. A deployment also registers the runner and the owner machine with the root. A registration has no expiry, so the owner machine and its runners keep admitting each other after the credentials lapse. As a deployment finishes, the running local broker adds the new runner to the runners it keeps policy in step with.

Redeployment issues a fresh host credential. It also refreshes the managed caller credential when that has less than two days left.

Protected files are replaced atomically, and live processes pick up the new credentials through Aster's verified credential-replacement API. A redeployment that changes the issuer delegation restarts the API. Other credential files the owner selected are not replaced automatically. The result reports the credential and delegation expiry times and the observations namespace.

The runner can renew the credentials it issues until root registration takes over. You do not need to redeploy before the issuer delegation expires. When the runner's delegation does not cover a new invite, `ax enroll invite` signs a new seven-day delegation with the root on the owner machine, and the runner installs it without a restart. See [issuer delegation refresh](runner-invites.md#issuer-delegation-refresh). Removing an SSH key, `ax undeploy` or purging an installation does not revoke ax credentials, registrations, issuer delegations or Exec grants that were already issued.

`ax enroll revoke` revokes a runner's registration, the record that admits its node identity. Use it on its own to pause a runner's transport identity: other nodes stop admitting the runner's connections. The runner's issuer delegation is unchanged, so a credential the runner signs for a new agent is still admitted elsewhere until the delegation expires. `ax enroll invite` neither asks a revoked runner for a ticket nor signs a new delegation for it, so that period is at most the seven days of the delegation it holds. The result always reports the issuer status: in JSON, `issuer.requested` is `false` for a plain revocation, and `issuer.status` is `active` while the runner can still sign credentials.

To retire a runner, or when you suspect it is compromised, run `ax enroll revoke --issuer`. It also revokes the runner as an issuer, in the same publication. Other nodes that hold the revocation refuse every credential the runner has signed, including those it signed earlier, so agents it invited that are not yet promoted lose access. Promote those first, or invite them again through another runner. Registrations the root already granted to agents that runner invited stay valid; revoke each with `ax enroll revoke` if they must end too. The result reports the registration and the issuer status separately.

Redeployment restores neither. Deployment refuses a runner whose registration is revoked, and it does not change issuer status. To readmit the runner, run `ax enroll reauthorize`. If you also revoked it as an issuer, run `ax enroll issuer --delegate <runner> --reactivate --reauthorizes <N> --revision <N+1>`, where N is the issuer revision that `ax enroll revoke --issuer` reported.

Name the fleet's other runners with `--peer` when you revoke one. You can also name the runner you are revoking. Once the owner machine holds the revocation it refuses that runner, so the runner may not receive its own revocation. ax then reports that it synchronized with every replica except the revoked runner, and the command succeeds. Afterwards, leave the revoked runner out of `--peer`: the owner machine no longer accepts it as a replica.

If the runner you revoke is the only `--peer`, no other replica can receive the revocation, and the runner's own agents learn policy only from that runner. ax stores the revocation on the owner machine, delivers it to no one and reports that propagation is pending. The command still succeeds. To deliver the revocation later, run the same command again with `--peer` naming another reachable runner; it sends the stored revocation unchanged. To cut the runner off at once, stop ax on its host or undeploy it.

<!-- src: crates/ax/src/enroll/registration.rs (RevokeArgs issuer, recipients, delivery, refused_subject, PROPAGATION_PENDING); crates/ax/src/enroll/policy.rs (plan_issuer_revocation, issuer); crates/ax/src/deploy/bootstrap/enrollment.rs ("deployment does not restore it"); crates/ax/src/deploy/undeploy.rs (removes the installation only) -->

### Retire or rename a runner

When a runner's machine is gone, or its installation has been replaced by one with a new node identity, retire the old identity from the owner machine:

```sh
ax admin nodes remove build-host
ax admin nodes remove build-host --format json
```

`ax admin nodes remove` takes the saved name or the node ID of a runner the selected profile deployed. It runs `ax enroll revoke --issuer` for that runner with the profile's fleet namespace, write secret and audience, and delivers the revocation to the profile's other deployed runners, so the retired machine does not need to be reachable. A runner that does not answer is left out and reported, and the revocation goes to the rest. The command fails when none of the other runners answers, and also when the profile has no other runner.

After the revocation is published, the command removes what the owner machine saved for the runner: every saved name for it, its `ax exec run` defaults, its direct addresses and the SSH destination pins that name it. A new deployment to the same destination can then use the same `--name` for the new identity. The deployment record and observer grant for the old identity stay on the owner machine, because a later `ax enroll reauthorize` and redeployment of that identity reuse them. If the command stops part way, run it again with the node ID: it replays the published revocation and finishes the removal.

The command refuses the owner machine itself and nodes this profile did not deploy. Revoke a node deployed from another profile, or an invited agent, with `ax enroll revoke`.

A runner's name is local to the owner profile. The root registration and the runner's own configuration do not contain it. To change it:

```sh
ax admin nodes rename build-host-new build-host
```

`ax admin nodes rename OLD NEW` moves the saved name and refuses a `NEW` that already names a node. Retire that node first if its machine is gone.

<!-- src: crates/ax/src/admin/nodes.rs (remove, rename); crates/ax/src/enroll/registration.rs (retire); crates/ax/src/deploy/handlers.rs (deployed_runner, forget_runner, claim_runner_destination) -->

### Job environment, deadlines and retention

In the `open` profile, normal OS permissions decide which directories a job can use. The supervisor switches to the job account before it enters the working directory, and the API does not resolve private directories through root. Older policies that restricted directories need an explicit migration, so they never gain wider access silently.

A job gets its account's `HOME`, `USER`, `LOGNAME` and `SHELL` and a predictable `PATH`. It does not inherit the deployment environment or SSH credentials. `ax exec run` in the CLI uses the saved target and cwd defaults unless you override them. MCP callers still supply both fields.

Jobs have no deadline by default. `--timeout-ms` requests one, subject to any maximum the owner or the grant sets. New configurations use `max_timeout_ms: 0`, which means no maximum. ax imposes no separate fixed job lifetime, and the harness schema permits deadlines longer than 24 hours. Bootstrap protocol 4 requires a current bundle, so an older runner cannot pass for one that has this behavior. Existing owner deadline limits stay in effect on redeployment.

Durable job records and retained output are always required. A separate audit journal is optional. Generated configurations have neither a local journal nor an HTTP collector. Owners can turn on the existing fail-closed audit mode, backed by a local journal or a collector. Output is retained for 24 hours and requests for seven days, independently of audit rotation and of how long a job runs.

Restricted cwd scopes in delegated action chains are rejected in `open` too. Use target or profile scopes instead, or bind the exact request digest.

### Redeployment

Redeployment preserves owner limits and other service settings, and checks pinned trust, identity, account and backend paths. It does not migrate between accounts automatically or accept a replacement identity after a purge. Local aliases and pins survive undeployment. To deploy a new identity to the same destination or under the same name, first retire the old one with [`ax admin nodes remove`](#retire-or-rename-a-runner). In system mode, an owner who changes backend resource limits must keep the helper and API settings consistent.

## Local deployment history

ax records each `ax deploy ssh` attempt locally before it makes any SSH call, including `--plan` attempts. `ax deploy ls` lists the attempts for the current profile and workspace, and `ax deploy ls -a` lists every workspace in that profile. Both support JSON, CSV and TSV. A successful response includes the operation ID and origin.

An interrupted attempt stays `in_progress`. A failed call is marked `failed_outcome_unverified`, because the host may have changed. See [harness integration](harness-integration.md) to attach harness and session context.

## Remove an installation

Inspect the removal first, then remove the installation. Use the same SSH connection options as for deployment:

```sh
ax undeploy ssh build-host --plan --format json
ax undeploy ssh build-host
ax undeploy ssh build-host --system --plan
ax undeploy ssh build-host --system --stop-services
```

Progress shows the SSH connection and the inspection and removal phases on stderr, with reminders while an operation waits. `--quiet` hides progress, and JSON, CSV and TSV output suppress it. Only the final verified result confirms removal.

By default, removal targets the SSH user's installation. `--system` selects only the Linux machine-wide installation, through root or noninteractive `sudo`. Removal does not need the installed binary to run, or a matching local bundle.

`--plan` inspects files and runtime blockers without changing remote files or services. A successful plan can still report `removal.blocked: true`, so read its `reasons` before you continue. The checks run again during removal.

### What removal deletes and refuses

Removal deletes the managed launcher, the checksum-verified versioned executables and the managed service files. System removal also deletes the managed supervisor launcher.

Removal refuses unmanaged launchers, modified service commands, symlinked installation directories, damaged releases, and extra files inside release directories. Deployment and removal share an installation lock. Repeating a removal after it succeeded reports `changed: false`. Empty directories or lock files may remain. Launcher backups are kept, and ax does not restore them automatically.

### Running services and jobs

Running managed services block removal unless you pass `--stop-services`. Removal never cancels jobs or kills client processes, so wait for jobs to finish or cancel them with `ax exec cancel` first.

- On Linux with systemd, active `ax-job-*.service` units block removal even with `--stop-services`, including jobs that belong to another installation.
- On macOS, removal also checks launchd job processes and refuses while any are running.
- When you permit it, removal stops only the selected managed host services. It then checks jobs and installed processes again before deleting files. A race or failure at that point can leave services stopped, so inspect the host before you retry.
- If removal cannot inspect jobs or services, that also blocks it.

Stop installed CLI and MCP clients and profile daemons first. Existing runtime sockets under the default ax home need inspection, even if they may be stale. These checks cover managed services, installed executable paths and standard ax runtime paths. They are not a lock against processes launched independently or against custom external runtimes.

On native Windows, removal also stops and unregisters the `ax-host` task. See [Remove a native Windows installation](deploy-windows.md#remove-a-native-windows-installation).

### Delete ax data with --purge

Configuration, credentials, logs, state and retained job history are kept by default. To delete the standard ax data paths as well:

```sh
ax undeploy ssh build-host --purge --plan
ax undeploy ssh build-host --purge
```

| Scope/platform | Data paths deleted by `--purge` |
| --- | --- |
| User Linux/macOS | `~/.ax`, `~/.config/ax` |
| System Linux | `/etc/ax`, `/var/lib/ax`, `/var/lib/ax-helper`, `/run/ax` |
| User Windows | `%USERPROFILE%\.ax`, `%LOCALAPPDATA%\ax\server.json`, `host.log`, `host.log.1`, `deployment.json` |

Purge does not follow POSIX symlinks, does not cross filesystem boundaries while deleting, and refuses mount points it detects. On Windows, purge refuses reparse points inside its data tree.

Purge leaves these untouched: external or custom state directories, OS keyring entries, OS accounts, user lingering, SSH settings, job workspaces and the other installation scope. Job files that you placed inside a purged ax data directory are deleted with that directory. Purging local credential files does not revoke external enrollment credentials or grants.

### Removal history

Removal attempts record their harness and workspace origin in the same local history as deployments, with `action: "undeploy"`. Older entries default to `"deploy"`. `ax undeploy ls` and `ax deploy ls` both show this shared history, and support `-a` and JSON, CSV and TSV output. A failed or interrupted removal can leave the installation partly removed, and ax never reports it as a rollback.

<!-- tested: An isolated Linux container passed system removal, active-job refusal, repeat removal, and an explicit system purge that preserved user state. A real Linux host passed a read-only removal plan. Windows removal stops and unregisters the managed `ax-host` task. A live-host run covered purging a configured deployment and removing the task, including restoring the earlier task and files. These runs do not establish behavior across a reboot. -->

## Next steps

- [Your first remote job](guides/first-task.md) walks through deployment, submission and recovery.
- Platform details: [Linux runners](deploy-linux.md), [macOS runners](deploy-macos.md) and [Windows runners](deploy-windows.md).
- [Updating ax](update.md): upgrade the runners you have deployed.
