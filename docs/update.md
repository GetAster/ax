# Updating ax

Check whether a newer signed release is available, then install it:

```sh
ax update --check
ax update
```

Both commands accept the global `--format json` option.

## What an update checks

A check verifies the release signature and metadata. An installation also
verifies the archive and the executable, checks the platform requirements, and
runs the new version's own version check before it switches the executable.
`ax update` never installs a version equal to or older than the one you have.
To roll back on purpose, use the release installer's `--version` option.

### Signing and freshness

The updater and release installer trust a single pinned Minisign public key.
It verifies the signature on the checksum list, which covers the release
manifest and packages. The manifest binds the requested release version and
platform to the expected package and executable.

The release feed advertises the latest version separately from the signed
release files. The signature authenticates those files. The updater has no
signed freshness deadline or independent view of the latest version, so a
stale feed can delay discovery of a newer release. It still refuses to install
an advertised version equal to or older than the installed copy.

Changing the trusted release key requires a new installer or ax binary obtained
through a trusted distribution channel. An installed updater cannot learn a new
trusted key from the release feed.

## Where versions are kept

The release installer keeps each version in its own directory, named by
checksum, and switches the `bin/ax` symlink to the new one. The previous
version's directory stays in place after an update.

A standalone binary is replaced atomically. The old executable is saved beside
it with `.previous` added to its filename, normally `ax.previous`.

If an installation fails, the executable you were using stays selected. The
updater needs write access to its installation directory and never asks for
elevated privileges.

## Restart running services

Daemons that are already running keep using their current executable until you
restart them. `ax update` prints the restart command for your installation's
layout:

| Installation | Restart command |
| --- | --- |
| Local client (managed or standalone install) | `ax exec daemon restart` |
| SSH-deployed host, system scope (Linux) | `sudo systemctl restart ax.service` |
| SSH-deployed host, user scope, Linux | `systemctl --user restart ax.service` |
| SSH-deployed host, user scope, macOS | `launchctl kickstart -k user/$(id -u)/dev.getaster.ax.host` |
| Windows | No self-update; redeploy with `ax deploy` to change versions |

`ax exec daemon restart` restarts only the local client broker. On a deployed
host, the running service keeps the old release until you restart the host
service itself.

## SSH-deployed hosts

An SSH deployment updates in place. `ax update` installs the release into the
deployment's checksum-named version directory and keeps the release it
replaces. It then switches the `bin/ax` launcher and records the update in the
node's local deployment journal. Service definitions and supervisor scripts
point at the launcher, so a restarted service starts the new release. Running
services keep their current release until they are restarted.

To redeploy from the owner machine instead, use `ax deploy ssh`.

The self-updater refuses to update:

- an installation from an unpublished updater;
- Cargo build outputs;
- binaries installed by a package manager.

Update those with their own build or package manager. An update inside a
container is lost when the container is recreated.

### Configuration check before the switch

On an SSH-deployed Unix host, `ax update` first runs the new binary's
configuration check against the deployed `server.json`. This is the same load
that host startup performs. A system deployment runs the check as the deployed
service account (`ax-service-user`), as the host does.

If the new version cannot parse the node's configuration, the update stops with
the check's own message. The previous version stays installed and active. The
downloaded release is kept in the deployment's checksum-named version
directory, and the message names its path.

When the refusal is about the pre-v1 messaging section, finish the transition
on the node itself:

1. Run the reset from the kept release:
   `/…/versions/<sha256>/ax messaging reset`. It refuses while exec jobs are
   running. Otherwise it stops the service, archives the old store without
   deleting it, and sets up messaging again in place. See
   [Reset a pre-v1 node](#reset-a-pre-v1-node).
2. Run `ax update` again.

### Hosts that predate the unified transport configuration

A Unix host whose configuration predates the unified transport shape fails the
same check, with an error naming `policy_read_ticket_file`. `ax update` refuses
it as well and keeps the release. The refusal names the recovery: run
`ax deploy ssh` once from the owner machine. The Configure phase of that
deployment migrates the ticket.

During that redeploy, the install step runs the check in deploy mode. Deploy
mode accepts exactly one refused shape, the one Configure migrates after the
switch: a standalone configuration whose retained ticket sits beside the
credential the deployment itself writes, and which still validates once the
ticket is gone. Every other refusal stops the install before the launcher
switch, because a shape that Configure cannot migrate would strand the node on
the new binary. These include:

- a credential path the deployment did not write;
- a configuration that still fails without the ticket;
- the pre-v1 messaging section.

ax uses deploy mode only when Configure will follow the switch. An
`--install-only` redeploy migrates nothing afterwards, so it accepts no
refusals at all.

The check cannot compare the retained configuration's values with the deploy
request, because the request lives in the owner's deployment record and not on
the host. If a field was edited by hand in an otherwise matching configuration,
the install goes ahead, and Configure's merge refuses it after the switch with
an explicit message. The compared fields (see `deploy/provision.rs`) are:

- the transport identity fields: policy namespace, audience, credential file
  and standalone-policy mode;
- the runner fields: `state_directory`, `root_public_key`, `helper_socket` and
  `user_supervisor`;
- the execution identity: the ceiling target and the account alias;
- the messaging and issuer sections.

### Windows hosts with the nested transport configuration

A Windows host with the earlier nested transport configuration cannot be
redeployed in place. Reset it with `ax undeploy ssh --purge`, then run
`ax deploy ssh` (see
[Migrating a pre-16 configuration](windows-host.md#migrating-a-pre-16-configuration)).
Local-only Windows hosts need nothing, because local mode has no transport
configuration.

## Reset a pre-v1 node

Version 1 does not migrate a node from the experimental pre-v1 messaging line.
You reset the node instead. A node that still carries the pre-v1 `messaging`
section fails to start on the current line. An update or redeploy to the
current line refuses with the same message and leaves the node as it was.

The refused update keeps the downloaded release in the deployment's version
directory and names its path, so you do not need to download it again. The
launcher still selects the pre-v1 version, which has no reset command, so run
the reset on the node itself with the kept release:

```sh
/…/versions/<sha256>/ax messaging reset
```

The command:

1. refuses while exec jobs are running
2. stops the service
3. archives the old store to a timestamped directory without deleting it, so
   pre-v1 messages are kept there rather than migrated
4. re-initializes messaging in place

The current service cannot read the old shape of the discovery record, so the
command copies the record into the archive and rewrites it in place. It reuses
the registration grant, so the owner machine does not need to be available.

If a reset fails partway, run the command again. After a completed or
interrupted reset, a second run repairs whatever remains (the discovery record
or the stopped service) instead of resetting again.

On a system deployment, run the reset as root
(`sudo /…/versions/<sha256>/ax messaging reset`). It checks the node's exec
jobs as the deployed service account (`ax-service-user` on Linux). Windows
hosts have no node-side reset. Reset them by redeploying: run
`ax undeploy ssh --purge`, then `ax deploy ssh`.

<!-- src: crates/ax/src/messaging_cli/reset.rs; crates/ax-messaging/src/messaging/provisioning.rs (legacy section detection) -->

## Automatic update checks

Release daemons check for a new version once after startup and then every 24
hours. A daemon announces a new version in its log once per lifetime. A failed
check does not affect messaging or execution. Nothing is installed or restarted
automatically.

To turn off these checks, set `AX_UPDATE_CHECK=0` in the daemon's environment.
Unpublished versions skip background checks.

## Supported platforms

The signed packages cover macOS ARM64 and Linux ARM64 and x64 with glibc. The
signed manifest states the minimum operating system and library versions.
Native Windows installs are upgraded by redeploying them; see
[SSH deployment](deploy-windows.md#native-windows).

## Cached deployment binaries

After a successful update, ax removes downloaded deployment binaries for other
OS, CPU and ABI combinations from `AX_HOME/cache/deploy`. A later deployment
downloads the matching binary for the new release. A deployment that is already
transferring a binary keeps its selection until the transfer finishes.

Check-only, no-op and failed updates leave this cache alone. The cleanup never
touches installed versions, rollback copies or bundles you supplied. If the
cleanup fails, ax reports that separately from the successful installation.

## Next

For installation locations and redeployment, see
[SSH deployment](ssh-deployment.md#installation-locations-and-upgrades).
