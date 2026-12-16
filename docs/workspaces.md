# Workspace file transfer

`ax workspace push` copies your working files to a runner, and
`ax workspace pull` copies files from the runner back to your client.
`ax exec run --workspace` pushes your files and then starts a supervised job in
them. Every transfer and every job has an ID that you can use to recover it
later.

Pushing again leaves unchanged files and their modification times untouched. A
pull uses the same transfer path in the other direction, with the same file
selection, verification, records and recovery. Transfer records are kept for
seven days. After that, the daemon removes them during its regular cleanup, so
recover a job within that window.

Workspace transfer is built on Portal Sync, a file transfer engine. It resolves
the selection, plans the changes, moves the files over the authenticated
connection, and checks the delivered bytes before it reports completion.

## Preview and push

A push copies files into a directory on the runner. Choose an existing
directory that the runner's execution account can use. If it does not exist
yet, create it with an ordinary job:

```sh
ax exec run --host build --follow -- /bin/mkdir -p /home/builder/project
```

Then run these on the client computer. The first command previews the push and
the second performs it:

```sh
ax workspace push --host build --source . --to /home/builder/project --dry-run
ax workspace push --host build --source . --to /home/builder/project
```

The first push or pull configures workspace access for you, so there is nothing
else to run. A dry run on a fresh runner is the exception, because a dry run
changes nothing. [Workspace access](#workspace-access) explains how to prepare
the runner when you want to preview before your first transfer.

The preview lists the planned changes, the files selected and excluded, and the
free space at the destination. It does not publish files or change the
destination. Without `--dry-run`, the push returns once every selected path has
completed.
Files sent over the connection are checked against the bytes that arrived.
Unchanged files may be recognised from filesystem identity and timestamps
instead. [Choose which files are sent](#choose-which-files-are-sent) describes the
default selection and how to change it.

## Run with your files

```sh
ax exec run --host build --cwd /home/builder/project --workspace . -- cargo test
```

`--workspace` names the local directory to send. `--cwd` names the directory on
the runner that receives the files and that the command starts in. ax records
the request, publishes the selected files, waits for the transfer to complete,
and binds that directory to the job before it launches. The command then returns
the normal job receipt. Add `--follow` to watch the output, or recover the job
later with `ax exec status` and `ax exec output`.

If you leave out `--cwd`, ax uses the runner's saved default directory, which may
be the account's home directory. Use a project directory instead when that
default holds the runner's private state. ax reports both remote paths if they
overlap.

`--workspace` always uses the default file selection. For custom exclusions,
push explicitly first, then run the command in the remote directory. Ordinary
jobs run with the execution account's filesystem access, as the
[security model](security.md) describes.

## Pull files back

A pull runs the same transfer in the other direction. The runner serves the
files and your client receives them into a local directory. For example, to
bring build outputs or logs back to your client:

```sh
mkdir -p results
ax workspace pull --host build --from /home/builder/project --to ./results --dry-run
ax workspace pull --host build --from /home/builder/project --to ./results
```

`--from` is an absolute path on the runner. `--to` is a local directory, and it
must already exist. The dry run reports the selection the runner resolved, the
planned changes and the free space at the local destination. Without
`--dry-run`, the pull returns once every selected path has completed.

Only a user-mode runner can serve a pull. A system-scope deployment owns system
files and registers no transfer source, so it cannot serve one. It can still
receive a push.

A pull never removes anything from the local destination, and it has no
`--delete` option. It uses the same IDs, records and status as a push. `--id`
names one pull, and repeating the command with that ID returns or waits for the
recorded outcome without copying again. By default, `--durability
reconstructible` completes without syncing each local file to disk. `--durability
durable` syncs and audits the result. See [Input durability](#input-durability).

## Workspace access

An ax-owned access list records which client and runner may use a workspace. The
first push or pull, including `ax exec run --workspace`, creates it
automatically before transferring. Only the configured, directly enrolled owner can change the runner's access list. Aster Enrollment checks peers live; the access roles do not grant
Exec authority or replace path and local ceiling checks. File contents travel
over the existing Aster connection. No Portal Tree or namespace secret is created.

A `--dry-run` preview never changes anything, so it does not configure access
either. On a fresh runner it reports that setup is missing. To preview before
your first transfer, configure access first:

```sh
ax workspace setup --host build
```

Running setup again keeps the existing workspace identity and revision. It
does not reactivate an inactive workspace or restore a withdrawn member. Each
endpoint acknowledges its own durable configuration; a partial update is not
reported as both endpoints accepting it. A changed root or node key fails
closed until the owner explicitly reconfigures both endpoints.

## Choose which files are sent

For a push, ax resolves the selection on your client. For a pull, the runner
resolves it.

At a Git worktree root, the default selection is the tracked working-tree files,
including staged additions and local edits. For a pull, this applies when the
source root on the runner has a `.git` directory. Git history and toolchains are
not copied. Untracked files are sent only when you name them with `--include`.

| Option | Effect |
| --- | --- |
| `--git` | Select tracked working-tree files explicitly. Without it, ax detects Git at the source root. |
| `--directory` | Select the directory's contents instead of Git-tracked files. |
| `--include PATH` | Add a path that the default selection leaves out, such as an untracked file. Repeatable. |
| `--exclude PATTERN` | Skip files that match the pattern. Repeatable. |
| `--allow-sensitive PATH` | Let one exact relative path through the sensitive-name filter. Repeatable. |
| `--delete` | Push only. Remove tracked paths that are missing from the Git working tree. |
| `--delete-path PATH` | Push only. Remove this path, which must be absent from the source. Repeatable. |

Review the dry run after changing the selection.

### Sensitive names

Some names are excluded even when Git tracks them. The filter checks every
segment of a path and ignores case. It skips names that start with `.env`, names
that end in `.pem` or `.key`, and these exact names: `.ssh`, `.aws`,
`.cloudflare`, `.gnupg`, `id_rsa`, `id_dsa`, `id_ecdsa` and `id_ed25519`. So
`config/.env.production` and `nested/.aws/credentials` are both skipped.

`--allow-sensitive relative/path` lets one exact relative path through. It never
turns the filter off, and `--include` does not override the filter. Repository
internals such as `.git` stay excluded even when you name them. The same rules
apply when you pull.

### Deleting files at the destination

Nothing is deleted by default. `--delete` removes tracked paths that
are missing from the Git working tree. Use repeatable `--delete-path path` for
other paths that no longer exist in the source. Workspace transfer does not
mirror arbitrary destination contents.

## Compared with rsync and scp

rsync and scp copy files over SSH, and the copy stops when the SSH session ends.
Workspace
transfer runs over ax's authenticated connection. It adds safer file selection,
verified delivery, transfer records and a link to the job that uses the files:

| | Workspace transfer | rsync | scp |
| --- | --- | --- | --- |
| Selection | Git-aware, with exclusions and sensitive-name protection | file lists and globs you provide | paths you provide |
| Delivery check | delivered bytes verified before completion | optional with `--checksum` | none |
| Large-file edits | content-defined delta against the destination's older copy | fixed-size block delta | the whole file again |
| Interruption | retained transfer ID; repeating it recovers the outcome | resume with partial files and care | restart from scratch |
| Records | recorded status per transfer | none | none |
| Ties to a job | `run --workspace` binds the transfer to a supervised job | separate step | separate step |
| Deletion | limited delete on push; no full mirror | `--delete` mirroring | none |

Workspace transfer copies files only when you run a command. Nothing runs in the
background to keep directories in step, so use rsync to mirror arbitrary
directories.

## How transfer moves bytes

### Connection

Transfers use the peer connection between your client and the runner. This is
the same authenticated endpoint and identity that execution and messaging use,
and it runs over QUIC. No SSH session is opened to move files. File data
travels on its own protocol connections through that endpoint, so a large
transfer does not hold up job status, output or cancellation calls.

### Dial direction

Push and pull open connections in different directions:

| | Push | Pull |
| --- | --- | --- |
| Client to runner | The client dials the runner to submit the push. | The client dials the runner for everything. |
| Runner to client | The runner dials back to the client to fetch the files (the reverse dial). | Not used. |

A push therefore needs the runner to be able to open a connection back to the
client. Suppose the client can reach the runner but the runner cannot reach the
client, for example because the client is behind strict NAT or a firewall. The
push then fails, and the recorded error names the reverse dial. Use
`ax workspace pull` in that case. It moves the same selection, with the same
records and verification, over the same transfer path.

### Delta transfer

Pushes and pulls are delta transfers. When the destination already holds an
older copy of a large file, the receiving side splits that copy into
content-defined chunks and sends their identifiers. The sending side chunks the
current file the same way and transmits only the chunks that changed. The
receiver checks the reassembled file against its whole-file digest before the
transfer reports completion.

Chunk sizes scale with file size, from a few KiB up to 96 KiB for
multi-gigabyte files. SQLite databases are matched block by block at their
declared page size. When edits stay in place, this resends less than
content-defined chunks would.

### When the whole file is sent

A file is sent whole in these cases:

- It is under 1 MiB. The extra negotiation would cost more than it saves.
- The destination has no older copy of it.
- It is large, but the link is fast. Chunking costs about 1 GiB/s per core.
  Once the transfer's own observed rate exceeds roughly half of that, resending
  the file is faster, so the receiver skips the delta.

The receiver caches chunk indexes of the files it delivers, so a later edit of
the same file skips the re-chunking pass. Unchanged files are recognised from
filesystem identity and timestamps and send no file data. The first push sends
all of the tree's file data. Deltas apply from the second transfer onward. The
counters in [Recover and measure](#recover-and-measure) report which of these
paths each transfer took.

## Recover and measure

ax generates a transfer UUID and prints it before the transfer starts. Supply
`--id` to choose one yourself, and keep it when you retry a transfer whose
outcome is uncertain. Uppercase UUIDs, such as macOS `uuidgen` output, are
accepted and printed in lowercase. `run --workspace` derives the transfer UUID
from its request ID and keeps the original Exec request ID and request digest.

```sh
ax workspace status --host build TRANSFER_ID --format json
ax workspace push --host build --source . --to /home/builder/project --id TRANSFER_ID
```

An ID names one transfer request and one publication of the source. Repeating
it checks that the options match, then returns or waits for the recorded
outcome. It does not copy files again. A completed status records what that
transfer did and does not show whether the destination still contains those
files. Use a new ID to send changes.

If the broker or the runner restarts during a transfer, inspect the recorded
status. A source publication that was lost while live cannot be captured again
under the same ID. Reconcile any associated job before you start another
transfer. For a run, keep the original request ID and arguments. An exact retry
recovers the existing job.

Results report `fetched_payload_bytes`, `delta_copied_bytes`, `delta_paths`,
`delta_basis_bytes`, `delta_cached_bases`, `delta_skipped_fast_link`, the elapsed
time and the observed rate of file data. Reused bytes come from files already
present at the destination, and an unchanged transfer can send no file data. These
counters exclude QUIC overhead and shared protocol traffic, so they are not
measurements of bytes on the wire. After a host crash, the accounting for an
interrupted transfer may be incomplete.

Structured commands support `--format json`, `csv` and `tsv`. When stdout is not
a terminal, json is the default. `--format pretty` keeps the human-readable
layout when output is redirected.

Transfer completion and job completion are separate results. A disconnected
client does not cancel an accepted transfer or job.

## Input durability

`--durability` chooses what a transfer does before it reports completion:

| Mode | Before completion |
| --- | --- |
| `reconstructible` (default) | Delivers the files without syncing each destination file to disk or auditing the whole result as a snapshot. |
| `durable` | Syncs the prepared data to disk and audits the selected result. |

Keep the same mode when you retry an ID. Neither mode makes the directory an
atomic filesystem snapshot.

The serving side publishes the selected source files directly and keeps no
immutable recovery copy. Avoid editing those files during a transfer. The
source is your client for a push and the runner for a pull.

After a power failure, inspect the transfer and the job, then use a new transfer
to establish the current inputs. Recovery never reruns a job automatically.

## Notes and limits

Workspace transfer supports runners installed under the SSH user. A runner
whose jobs run under a different OS account is not supported.

The live transfer protocol requires matching current client and runner builds.
After upgrading, restart both sides:

| Side | Restart |
| --- | --- |
| Client | The local broker, with `ax exec daemon restart` |
| Deployed runner | The host service: `ax.service` under systemd, `dev.getaster.ax.host` under launchd |

Both endpoints must use the current access format. There are no live workspace
records to migrate. `ax update` removes recognized obsolete workspace authority
metadata; it preserves workspace files, job records and current access lists.
Restart both sides after updating, then run `ax workspace setup --host build`.
There is no Portal layout migration command.

## Next steps

- [CLI reference](native-cli.md): the job commands that take `--workspace`.
- [Jobs and results](tasks-and-results.md): follow a job through its states,
  retry it or cancel it.
