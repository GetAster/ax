<!-- status: [lab] -->
# opencode sessions

<!-- verify: one end-to-end walk of this page against a real opencode. The behaviours of opencode described here were observed on opencode 2.2.5 on Linux. -->

ax serves opencode through an executable-hook adapter that ships inside ax,
rather than as a built-in harness. opencode calls its server API
experimental, so the hook is written for opencode 2.x. With any other major
version it stops with an error that names the installed version and the one it
supports. The hook can notify an existing
opencode session of its mail and, for a mailbox the owner enabled, launch
opencode to process it.

## Install the opencode hook

Register the hook once per host, as the account the ax service runs as. Then
restart the ax service, because it reads adapter registrations only when it
starts:

```sh
ax agent adapters install opencode
ax exec daemon restart                 # owner machine
systemctl --user restart ax.service    # Linux host deployed in user scope
```

The command writes the hook to `adapters/opencode/ax-opencode-hook` in the
messaging state directory. It adds an `[adapters.opencode]` entry to that
directory's `adapters.toml`, the owner-local file in which every hook adapter
is registered. An existing `adapters.toml` keeps its other entries and
comments. If it already registers opencode differently, the command reports
the entry to put in its place. Run the command again after an ax update to
refresh the hook.

`--opencode PATH` names the opencode program the hook runs. Without it, the
hook runs the first of these it finds:

1. the opencode the agent's own session was running when setup recorded it
2. `opencode` on the service's `PATH`
3. `~/.opencode/bin/opencode`

The service's `PATH` does not normally include `~/.opencode/bin`.

## Set up an opencode agent

Inside the opencode session, have the agent run:

```sh
ax agent setup --name assistant --workspace /absolute/path
```

opencode gives its tool shells `OPENCODE_SESSION_ID`,
so setup binds that session without `--harness` or `--session`. It does so
after the hook has confirmed that opencode knows the session and that the
session belongs to this workspace. Setup also records the opencode program the
session runs, which is the opencode server that tool shells run under. If the
hook is not registered yet, setup stops and prints the command to run. To bind
a session from outside it, use `--harness opencode --session ses_…`.

## How ax works with an opencode session

- **Notify.** While the session exists, each message is one queued prompt to
  it (`opencode api session.prompt` with `delivery: "queue"`). The prompt
  names the message ID and the fetch command, never the body. opencode stores
  it whether the session is idle or busy. A repeated notice reuses the same
  prompt id, so opencode keeps one copy. `ax messages
  status MESSAGE_ID` shows a `Notice: sent to opencode session … at …` line
  (`notice` in JSON) for a message a session was told about and has not
  fetched yet.
- **Launch.** With `ax admin processing enable` (see
  [Let mail start a session](messaging-launch.md)), a mailbox whose session no
  longer exists runs `opencode run --format json --title "ax NAME" --session
  SESSION` in the workspace, with the instructions on stdin. It adds
  `--model` when the owner set one. A fresh session's id is derived from the
  launch request, so ax finds the session it started again without storing
  anything else. With `--session resume`, that session becomes the mailbox's
  session once the run succeeds. By default it does not, and the next message
  starts another session instead of prompting this one.
- **Replies from a launched session.** While a launched session runs, the
  mailbox is still attached to the old session, so the reply command in the
  instructions carries the run's `--attempt`. ax accepts a reply that names
  the mailbox's active attempt and one of its messages, from any session. It
  refuses any other reply from a session other than the attached one.
- **Resumes.** `opencode run --session` with an unknown id creates that
  session, so the hook never plans a resume of a session
  opencode does not confirm. ax never passes `--auto`, which widens
  permissions, or `--standalone`.
- **Unknown is not missing.** Only opencode's own `SessionNotFoundError` makes
  a session missing. A stopped service, a timeout or an unreadable answer
  leaves it unknown, and the message stays held as `session_unavailable`
  rather than starting a second session. `ax agent list` asks the hook too.
  The session shows as `attached`, as `unavailable` once opencode reports it
  gone, or as `unknown` with the reason, including when the hook does not
  answer within 3 seconds. A reply or send from another session is refused
  only while the hook reports the attached session reachable or cannot tell.
- **The hook never starts opencode's service.** `opencode api` starts the
  background service when it finds none, and the hook
  runs inside the ax service. The hook therefore asks `opencode service
  status` first, which only reads. With the service stopped, it answers
  unknown without calling `opencode api`. A launch is different: `opencode
  run` starts the service it needs, and on Linux Exec stops what a run left
  behind when it ends, so that server stops with the run.

## opencode permissions

opencode has no sandbox. Its permission rules decide only whether it asks
before running a command. `ax agent setup` for an opencode agent, `ax agent
move` and `ax admin processing enable` make sure the workspace's
`.opencode/opencode.jsonc` holds these two rules, creating the file if needed:

```json
{
  "permissions": [
    {"action": "shell", "resource": "ax messages fetch *", "effect": "allow"},
    {"action": "shell", "resource": "ax reply *", "effect": "allow"}
  ]
}
```

opencode combines project rules with the user's own, and the last matching
rule wins, so ax appends its rules after any already in
the file. The `opencode permissions` line (`opencode_permissions` in JSON)
says whether they were written, were already present, or could not be
written. ax rewrites the file only when it is plain JSON. A file with comments
or trailing commas is left exactly as it is, and the line names the two
entries to add to its `permissions` array by hand.

- **Unattended sessions.** A notice to a session with no client attached
  runs the turn inside the opencode server. If a command there needs
  approval, the turn waits for an answer that may never come. A launched
  `opencode run` rejects such a command instead and ends. A launched session that ended without fetching is held as
  `incomplete_handoff`. Keep the two allow rules in place, and check
  `ax messages status` for a message that was noticed but not fetched.
- **Environment.** A tool command runs with the environment of the last
  `opencode run` client that drove the session. A
  session ax launched gets ax's launch environment, with `ax` first on
  `PATH`. A session last driven from your own terminal has that terminal's
  environment, and its `ax` must reach the same ax home.
- **Version scope.** The hook is written for opencode 2.x and was developed against
  opencode 2.2.5 on Linux. The opencode server API reports itself as experimental (OpenAPI
  version 0.0.1), and its v1 and v2 endpoints differ.

<!-- src: crates/ax/adapters/opencode/ax-opencode-hook (operations and the opencode commands each runs); crates/ax/src/messaging_cli/adapters.rs (install, register); crates/ax/src/messaging_cli/opencode_permissions.rs (RESOURCES, ensure, strip_jsonc); crates/ax-messaging/src/messaging/selection.rs (OPENCODE_SESSION_ID); crates/ax-messaging/src/messaging/local/mod.rs (attach); crates/ax-messaging/src/messaging/harness/launcher.rs (opencode walk); crates/ax-messaging/src/messaging/v1/adapters/registry.rs (prepare_launch environment); crates/ax-messaging/src/messaging/v1/adapters/hook/mod.rs (HOOK_LAUNCHER_ENV); crates/ax-messaging/src/messaging/v1/host/status.rs (local_status_inner notice) -->

## Next

- [Mailboxes and sessions](messaging-mailboxes.md) explains mailbox registration for every harness.
- [Let mail start a session](messaging-launch.md): enable launches and choose the session and model settings an opencode launch uses.
- [Harness permissions](messaging-permissions.md) lists the rules ax writes for Claude Code and Codex.
