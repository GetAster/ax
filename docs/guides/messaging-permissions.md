<!-- status: [lab] -->
# Harness permissions

`ax agent setup`, `ax agent move` and `ax admin processing enable` write
permission rules for the harness, so that an agent can fetch and reply without
an approval prompt. The sections below show the rules each harness receives
and how to change them. The opencode rules are described in [opencode
permissions](messaging-opencode.md#opencode-permissions).

## Claude permissions

Claude Code's own permission settings decide what a Claude session may run. ax
adds no permission flags. Without a rule, a live session would stop for an
approval prompt on every fetch, and a launched session runs non-interactively
and cannot answer one.

So these commands add four rules to `permissions.allow` in the workspace's
`.claude/settings.local.json`:

- `ax agent setup` for a Claude agent
- `ax agent move` to a new workspace
- `ax admin processing enable` for a Claude mailbox

They create the file if needed and keep every other setting:

```json
{
  "permissions": {
    "allow": [
      "Bash(ax messages fetch:*)",
      "Bash(ax messages inbox:*)",
      "Bash(ax messages status:*)",
      "Bash(ax reply:*)"
    ]
  }
}
```

The rules allow fetching and replying, plus the two read-only mailbox checks,
`inbox` and `status`. `ax messages retry` and `ax messages watch` still ask
for approval. `retry` can re-send any message retained on this machine,
including the owner's, and `watch` streams events until stopped.

ax adds whichever of the four rules are missing and never removes a rule. A
file from an earlier ax that allowed only fetch and reply gains `inbox` and
`status`, and a broader rule you added yourself stays.

The `Claude permissions` line (`claude_permissions` in JSON) says whether the
rules were written, were already present, or could not be written. ax never
rewrites a file that is not a JSON object. Instead, it names what to add by
hand. When some rules were already present, the line lists the rules ax added
and then the rules that were already there. `added` in JSON lists what this run added, and the
Codex and opencode lines report the same way. Repeat setup reports the rules
as already present. Disabling processing leaves the file alone. A manual or
Codex agent gets no file.

`ax agent remove` does not undo what ax wrote for the harness: the Claude
rules, the Codex rules file and the Codex trust entry, or the opencode rules.
Another agent may share the workspace, you may rely on the trust entry for
your own Codex use, and ax cannot tell whether it or you wrote an entry. Once
no other agent of the same harness is registered in the workspace, remove
prints a `Left in place:` line (`left_in_place` in JSON) for each file and
entry still there, saying how to remove it by hand.

- Claude Code honours these rules only in a workspace it already trusts. Open
  the workspace in Claude Code interactively once and accept the trust prompt.
  ax cannot do that for you. In an untrusted workspace Claude prints `Ignoring
  N permissions.allow entries`.
- A denied command does not fail the run. The fetch is refused and nothing is
  picked up. `ax messages status MESSAGE_ID` shows the message `held` with the
  reason `incomplete_handoff` and a `Held because:` line naming the attempt
  and its Exec job.
- To let the agent do more, add rules to the same file. For example, `"Bash(ax
  send:*)"` lets it send mail, `"Bash(ax messages:*)"` allows every `ax
  messages` command including `retry` and `watch`, `"Bash(cargo test:*)"` runs
  a project's tests, and `"Edit"` lets it edit files. Claude Code's permission
  mode and its other settings files still apply. See Claude Code's permission
  documentation.
- Codex and opencode agents get rules for `ax messages fetch` and `ax reply`
  only. See [Codex permissions](#codex-permissions).

<!-- tested: Claude Code 2.1.322 on Linux, trusted workspace, no default permission mode -->
In Claude Code, `Bash(ax messages:*)` allows a
command written as `ax messages …` but not one written with an absolute path.
For that reason every command ax tells a session to run, in notices and in
launch instructions, names bare `ax`, and the launch PATH resolves it to the
running binary.

<!-- src: crates/ax/src/messaging_cli/claude_permissions.rs (RULES, ensure); crates/ax/src/messaging_cli/handlers.rs (agent setup) -->

### Claude notice hook

On macOS and Linux the same commands also add three hook entries to the
workspace's `.claude/settings.local.json`: a notice entry under `SessionStart`
and under `Stop`, and a session-start entry under `SessionStart`. Each notice
entry runs a small waiter in the background:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "command -v ax >/dev/null 2>&1 || exit 0; ax internal session-wait --harness claude >&2 2>/dev/null; [ $? -eq 10 ] && exit 2; exit 0",
            "asyncRewake": true,
            "rewakeMessage": "ax notice:",
            "rewakeSummary": "ax notice",
            "timeout": 86400
          }
        ]
      },
      {
        "hooks": [
          {
            "type": "command",
            "command": "command -v ax >/dev/null 2>&1 || exit 0; ax internal session-context --harness claude 2>/dev/null; exit 0",
            "timeout": 5
          }
        ]
      }
    ],
    "Stop": [ ... the same notice entry ... ]
  }
}
```

The waiter starts when a person starts, resumes or clears a session in the
workspace, and again when each turn ends. It waits until the ax service has a
notice for that session, then prints the notice and exits, and Claude Code
wakes the agent with the notice as its input, prefixed `ax notice:`. The
terminal shows the wake as `ax notice`. Running setup again adds the two
labels to an ax entry written without them. The waiter does nothing in sessions started with
`claude -p`, including sessions ax launches, in a workspace with no Claude
mailbox, or on a machine where `ax` is not installed. One waiter serves each
session at a time.

The session-start entry tells an attached session that it is a mailbox. Each
time a session in the workspace starts, resumes, is cleared with `/clear` or
is compacted, it asks the running ax service which of the workspace's
mailboxes are attached to that session. When one is, it prints one line that
Claude Code adds to the session's context. The line names the mailbox, says
that the session's user set it up with `ax agent setup`, and tells the agent
to fetch the message an `ax notice` names without asking first. A session
cleared with `/clear` keeps no memory of setup, and this line is what lets it
fetch the next message on its own. The entry prints nothing in a session with
no attached mailbox, in sessions started with `claude -p`, or when the ax
service is not running, and it never starts the service. It changes no
attachment and records no pickup, and it finishes within about two seconds.

ax adds the entries that are missing and keeps every other hook. The `Claude
hooks` line (`claude_hooks` in JSON) says whether the entries were added, were
already present, or could not be written, in which case it shows the entries to
add by hand. Running setup again in a workspace that has only the two notice
entries adds the session-start entry. `ax agent remove` leaves the entries in place and reports them
on a `Left in place:` line, like the rules.

<!-- src: crates/ax/src/messaging_cli/claude_permissions.rs (HOOK_COMMAND, CONTEXT_HOOK_COMMAND, ensure_hooks); crates/ax/src/messaging_cli/session_wait.rs; crates/ax-messaging/src/messaging/harness/unix/waiters.rs (session_mailboxes); crates/ax-messaging/src/messaging/harness/mod.rs (session_context) -->
<!-- tested: hook wake on Claude Code 2.1.325 (macOS) and 2.1.322 (Linux), bypass mode -->
<!-- verify: session-start entry with a released ax in a live Claude Code session after /clear and after compaction -->

### Notices held by Claude Code

A session started after setup wrote the hook entries receives its ax notices
through the hook, in every permission mode, on macOS and on Linux. ax then
writes nothing to the session's socket, so Claude Code has nothing to hold.
When a person stops a turn with Esc, no new waiter starts until the next turn
ends. After ten minutes without a waiter, ax writes notices to the socket
again.

A session without the hook entries, because it started before setup wrote
them or because setup has not written them in that workspace,
receives notices through its socket. Claude Code checks every message written
to a session's socket. A session that asks before running commands receives ax
notices. A session that bypasses permission prompts may hold them and print
this line:

```text
Held peer message — from an unidentified session; preview: «ax: this session is
attached to mailbox assistant, and a message…» … — not delivered to Claude (1 held).
The sender did not attest its permission mode and this session bypasses
prompts. Review it below, or set "crossSessionInbound" to "accept".
```

The message stays pending in ax, and `ax messages inbox` lists it. Approve the
held notice in the session to pass it to the agent, or restart the session so
that it starts with the hook entries.

## Codex permissions

Codex runs every tool command in a sandbox that can read the disk but cannot
connect to the ax socket. A live or launched Codex session therefore gets
`Operation not permitted` from `ax messages fetch`. A Codex rules file lets
exactly those commands run outside the sandbox.

These commands make sure `<workspace>/.codex/rules/ax.rules` holds the two
rules below:

- `ax agent setup` for a Codex agent
- `ax agent move` to a new workspace
- `ax admin processing enable` for a Codex mailbox

They create the file if needed, and add only the missing lines to an existing
one:

```text
prefix_rule(pattern=["ax", "messages", "fetch"], decision="allow", justification="ax supervised mailbox fetch")
prefix_rule(pattern=["ax", "reply"], decision="allow", justification="ax supervised reply")
```

Codex then runs a command that starts with those words outside its sandbox
without asking. Every other command stays sandboxed. The rules apply to every
Codex session in that workspace, including sessions ax did not start.

The `Codex permissions` lines (`codex_permissions` in JSON) say whether the
rules were written, were already present, or could not be written, and whether
Codex trusts the workspace. ax refuses a symlinked `.codex`, `.codex/rules` or
rules file, and names the lines to add by hand.

### Workspace trust

Codex reads `<workspace>/.codex/` only in a trusted workspace. Trust is an
entry `[projects."<path>"]` with `trust_level = "trusted"` in
`$CODEX_HOME/config.toml` (default `~/.codex/config.toml`), either for the
workspace itself or, inside a Git repository, for the repository root. A
trusted parent of a workspace outside a repository does not count.

- When neither entry trusts the workspace, ax adds the one Codex would add:
  for the repository root inside a Git repository, otherwise for the
  workspace. It prints `Codex trust: ax trusted <path> for Codex in <config>`
  (`trust` in JSON is `{"state": "trusted", "written": true, "config": …,
  "project": …}`). The table is appended to the end of the file and every
  other byte is kept. A missing file is created holding just that table,
  private to the account.
- ax does this as the account that owns the workspace: in setup, from the
  agent's own session, and for `ax admin processing enable HOST/AGENT`,
  through the host's own `ax`.
- ax never changes an entry that is already there. A folder set to
  `trust_level = "untrusted"` stays untrusted, and the output says so.
- A config that is not valid TOML is reported as `unknown`. A symlinked
  config, or one ax cannot write, is reported as `not_trusted` with the
  reason. In both cases the output names the entry to add by hand. You can
  also open `codex` in the folder once and accept the trust prompt.
- To undo it, delete the `[projects."<path>"]` table ax added. The output
  names it. Codex then asks again the next time it starts in the folder.

### Commands the rules cover

- Codex checks each command of a chain joined by `&&`, `||`, `;` or `|`
  separately. A `$…` expansion, backticks, a redirection, a heredoc or an
  environment assignment in front makes Codex run the whole command in the
  sandbox, where it fails. The fetch output therefore gives the reply as
  `ax reply MESSAGE_ID 'your message'`, with the text in single quotes, and a
  Codex notice says to keep it that way. Launch instructions give the reply
  with `--attempt`, `--workspace` and `--from`.
- To allow more, add `prefix_rule(...)` lines to the same file or to another
  file in `.codex/rules`. For example, `prefix_rule(pattern=["ax", "messages",
  "status"], decision="allow")` lets sessions check a message's status. ax
  keeps lines it did not write. A rule runs its command outside the sandbox
  without asking.
- Of the ax commands, only `ax messages fetch` and `ax reply` are guaranteed
  never to start the ax service, because a harness may run them outside its
  sandbox. When the service is stopped, for
  example straight after a reboot before anything else ran, they fail with
  `the ax host service is not listening` and a hint. Run any other ax command,
  such as `ax admin status`, or start ax, then repeat.
- ax never launches Codex with `--ignore-rules`, `--ignore-user-config`, a
  `--dangerously-*` flag or a full-access sandbox. The rules and the account's
  Codex configuration apply to launched sessions too.
- A launched Codex session whose fetch was refused ends without picking the
  message up. `ax messages status MESSAGE_ID` shows it `held` with
  `incomplete_handoff` and a `Held because:` line.

<!-- tested: Codex 0.167.0 on macOS, trusted workspace -->
With this file, `codex exec` runs `ax messages fetch` and `ax reply` outside
its sandbox without a prompt, and other commands stay sandboxed. To run setup
from a live Codex session, follow [The first setup inside
Codex](#the-first-setup-inside-codex).

<!-- src: crates/ax/src/messaging_cli/codex_permissions.rs (RULES, ensure, trust); crates/ax/src/messaging_cli/harness_permissions.rs; crates/ax/src/messaging_cli/handlers.rs (endpoint_without_starting) -->

### The first setup inside Codex

`ax agent setup` writes the rules file itself, so the first setup in a Codex
workspace runs before any rule allows it. The sandbox refuses its connection
to the ax socket. ax reports this as `access to the ax host service socket at
… was denied`, rather than reporting a stopped service. Under Codex's default
approval policy the session cannot ask to run the command outside the sandbox,
so approve that one command yourself:

1. In the Codex session, open `/permissions` and choose "Ask for approval".
2. Run `ax agent setup --name NAME --workspace /absolute/path` and approve it
   when Codex asks.
3. Setup trusts the folder in Codex's `config.toml` (the `Codex trust: ax
   trusted …` line). If it reports that it could not, trust the folder when
   Codex asks. Codex asks once `<workspace>/.codex/` exists, even when a
   parent folder is already trusted.

Sessions started after the workspace is trusted run `ax messages fetch` and
`ax reply` without a prompt, including sessions ax launches with `codex exec`.

<!-- tested: Codex TUI 0.166.0 with app-server daemon 0.167.2 on Linux; setup approved through /permissions, folder trusted at Codex's prompt, then a launched codex exec session and a new TUI session ran fetch and reply without a prompt. verify: setup writing the trust entry itself, with a live Codex session. -->

<!-- src: crates/ax-messaging/src/messaging/local/unix.rs (unreachable: a permission-denied connect names the missing access); crates/ax/src/messaging_cli/codex_permissions.rs (ensure, trust) -->

## Next

- [Mailboxes and sessions](messaging-mailboxes.md): run `ax agent setup` and see what it writes for each harness.
- [opencode sessions](messaging-opencode.md#opencode-permissions) lists the rules ax writes for opencode.
- [Let mail start a session](messaging-launch.md) explains `ax admin processing enable`, which writes the same rules.
- [Security model](../security.md) explains how ax separates message authority from execution authority.
