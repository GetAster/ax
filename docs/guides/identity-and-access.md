# Access and execution accounts

Deploying a runner settles two questions: which client may ask it to run work,
and which OS account runs that work. Messaging between agents adds a third:
which agent sent a message.

ax keeps four identities apart. Each has its own key or account and its own
job:

| Identity | Held as | What it decides |
| --- | --- | --- |
| Owner | The root key, kept on the owner machine | Signs owner credentials and grants. Messages sent with `ax admin send` come from the owner. |
| Node (transport) | A node key on each machine. The private key stays on that machine. | Identifies the machine's transport connections. A runner admits a connection by checking this identity against its trusted root. |
| Agent | A private agent key per mailbox name, kept outside the workspace | Signs messages sent as that agent, and signs its pickup of received messages. |
| OS execution account | An account on the runner | Decides which files and network access a job has. |

Knowing a machine's address or saving a name for it grants no access.
Harness, session and workspace labels are not identities either. See
[harness labels](#harness-labels).

## Optional owner setup

> This step is optional because `ax deploy ssh` will do this one-time setup if
> it hasn't been done.

Run it early only if you want to see or back up the identities before
deploying:

```sh
ax admin setup
ax admin setup --profile work --format json
```

The command prints the profile name, root public key and local node ID. Running
it again keeps the same keys. When you deploy for the first time, deployment
reuses the identities that admin setup created.

The root key signs owner credentials. The node key identifies this machine's
transport connections. Admin setup also prepares local transport enrollment and
a root-signed grant that lets this node register its local agents.

Admin setup starts no service and publishes no remote Exec grant. The broker
starts when it is needed and shares the one existing node with Exec.

If an established key is missing, or does not match the recorded public
identity, setup refuses to replace it. Restore the matching backup instead of
generating a replacement for that profile.

Back up the root key to a new protected file and keep it offline:

```sh
ax key root export --out root-backup.key
```

## What SSH deployment configures

`ax deploy ssh` uses your SSH access to install and configure the runner. The
client keeps the owner's root key and its own node key. The runner gets a node
key of its own, and receives the trust and execution policy it needs to accept
this client. Each private node key stays on the machine it belongs to.

Deployment saves the runner's identity and a local name for it. Later `ax exec`
commands connect over authenticated ax connections and use the installed
policy. They do not open a new SSH session for each command. An address or a
saved alias on its own grants no permission to execute.

Keep the client's ax state directory, normally `~/.ax`, private. On macOS, the
root key is stored in the system keystore by default. Node keys and credentials
are kept in protected local files. Do not copy the whole directory to another
machine as a shortcut for setting it up.

## Agent identities and message acceptance

### Register an agent

After deployment, register each agent on the deployed machine:

1. Open the agent's own session. Setup binds whichever session runs it, so do
   not run it from a subagent or a helper script.
2. Choose the workspace explicitly, and a name that is unique on this host.
3. Run setup:

   ```sh
   ax agent setup --name assistant --workspace /absolute/path
   ```

The host service checks, through Unix peer credentials, that the caller is the
configured payload account, the OS account that the host's jobs run as. It
then signs the public registration with its
node grant. The agent never reads the service's node key and does not create
another owner root. On an owner machine, the optional `ax admin setup` prepares
the same registration path.

Setup keeps the agent's private key outside the workspace. It writes the public
selection data, which holds no secrets, to `agent.ax.toml` in TOML. Parse that
file as data. Never source it as a script.

Running setup again with the same name keeps the same identity, and setup
rejects a changed node assignment for that name. A different name creates a
separate mailbox. Setup does not rename the existing one.

Agents that run under the same OS account share its authority. The account
does not separate them from one another, so they have to trust each other. The
[security model](../security.md) explains this boundary.

`ax agent list` shows the active local registrations and their session status.

If an agent's selection is missing from `agent.ax.toml`, run setup again with
the same name and workspace. Setup restores the selection from the retained
key. If a failed setup left behind a selection that was never registered, setup
backs it up under the private agent key directory before replacing it. Setup
never replaces a selection that belongs to another retained registration.

### Setup output and Git

Setup prints the registered name and workspace. Add `--json` or
`--format json` for a structured result.

In a Git working tree, setup adds `/agent.ax.toml` to the workspace's
`.gitignore` when needed and keeps the existing ignore rules. If Git already
tracks the file, setup warns and leaves it in Git. Untrack it, then run setup
again:

```sh
git rm --cached -- agent.ax.toml
```

If `.gitignore` is unsafe or cannot be written, setup warns, keeps the
registration, and asks you to fix the exclusion. A workspace outside Git needs
no ignore file.

### Move or remove an agent

If you registered an agent in the wrong workspace, move it:

```sh
ax agent move NAME --workspace /correct/path
```

The agent keeps its identity and its messages. Move removes the old session
binding. Run from Claude's Bash tool, it attaches the current session.
Otherwise, run setup from the conversation that should receive the agent's
notifications.

Move needs `--takeover` when it would detach a session that is still
reachable. There are two exceptions:

- A session can move its own mailbox without `--takeover`.
- A stored attachment whose session is dead is replaced without it.

A mailbox that uses a hook adapter needs `--takeover` to move to another
workspace. Only Claude Code and Codex export a caller session ID, so ax cannot
establish that a custom adapter's caller is the same session.

To revoke a registration made by mistake, run `ax agent remove NAME`. Removal
keeps the keys, the messages and the revocation records, and frees the name for
a new identity. The removed key cannot register again.

If a move or a removal is interrupted, repeat it with the same arguments to
finish the local cleanup. Both commands need the existing authorized local
account. They are not remote management endpoints.

### Send a message

| Command | Sends as | Sends to |
| --- | --- | --- |
| `ax send assistant "Hello"` | The selected local workspace agent | An agent on this machine |
| `ax send host/assistant "Hello"` | The selected local workspace agent | An agent on another host |
| `ax admin send host/assistant "Hello"` | The owner root | An agent on another host |
| `ax admin clear host/assistant` | The owner root, through the host that holds the mailbox | Discards the queued unfetched messages of an agent mailbox |

The `host` part names an existing node through a saved host alias. Deployment
saves one, and `ax exec alias NAME NODE_ID` saves one for a node you already
have. Messaging needs no Exec grant. Clearing is the owner's instruction to
the host that holds the mailbox: the host commits each cleared message's
terminal disposition and never acts on a request another root signed.

You can sign a message addressed to a host and mailbox name while that host is
offline. When the receiving host accepts it, the host assigns the message to
that mailbox once. If the name is reused later, the retained message is not
redirected. A message addressed to an exact key, which includes every reply,
keeps that recipient key.

### Forwarding and acceptance

Keep the message ID that `ax send` prints. The sender's daemon saves the signed
message before forwarding it. If the receiving host is offline, the daemon
retries for three days, with exponential backoff capped at about five minutes.
A peer connection event triggers forwarding straight away.

"Queued locally" and "accepted for delivery" are different states. A message is
accepted only when the receiving host returns its durable receipt, and that
receipt is the proof of acceptance. From then on the receiving host is
responsible for delivering the message to the agent, even if the sender
disconnects.

Check the message with `ax messages status ID`, using the original ID. A lost
acknowledgement is no reason to send the message again under a new ID.
Interrupting the CLI stops it watching in the foreground. Cancelling a message
is a separate, explicit step.

`ax messages inbox` inspects the selected local agent's inbox. There is no
listing of all correspondence under the owner root.

### Check and cancel messages as the owner

The owner can manage the message records retained on this node:

```sh
ax admin status
ax admin status MESSAGE_ID
ax admin status --all --format json
ax admin cancel MESSAGE_ID
```

By default the list shows outstanding messages. `--all` adds terminal records.
A record is terminal when its message was cancelled, fetched or answered. A
forwarded message whose destination reported a final reply, or no further
action, needs no more attention from the owner.

Status reports one of these states: waiting for host, delivered to host,
delivered to agent, cancellation pending, cancelled, expired and permanent
failure. The detail for a message explains its retry and deadline information,
and says when the destination's acceptance is uncertain.

Expiry after a lost receipt does not show that the agent never received the
message. The forwarding deadline does not expire a message that the receiver
has already accepted.

You can repeat a cancellation. If the message cannot yet have been
transmitted, cancellation completes locally. Otherwise it needs the receiving
host's acknowledgement, and it may stay pending until that arrives.

At the receiver, cancellation prevents any later fetch. If the agent's fetch
committed first, ax reports that the message was already delivered to the
agent and cannot be cancelled. Neither cancellation nor delivery deletes the
retained record.

### Session attachment and notification

When setup runs through Claude Code's Bash tool, it captures that
conversation's exported session ID and socket, and reports whether attaching
succeeded. ax and Claude must run under the same OS account. The session
binding and the optional child token stay in private host state, outside
`agent.ax.toml`.

To send notifications to a different session, run setup from that session. If
the previous session is still reachable, add `--takeover`. The notification
target changes and the agent identity stays the same. Running setup outside
Claude keeps any existing attachment and reports whether its endpoint is
available.

When a message arrives, the receiving host commits its acceptance before it
notifies the harness. ax then sends the attached conversation a one-line
notification that names the mailbox and holds an `ax messages fetch ID`
command. The notification leaves out the message body.

Fetch and reply find the mailbox from the message ID: with no `--workspace`,
`--agent` or `--from`, they act as the mailbox on this host that the message
was delivered to, from any directory. They never fall back to the owner. An ID
the host does not hold, or one addressed to the owner or to a mailbox not
registered on this host, fails with an error that says so.

Fetch reads the retained inbox message and marks it `delivered`. Delivered
means picked up. It does not mean processed or completed. Fetching again
returns the same retained message, because fetch does not consume or delete it.
`ax messages inbox` is read-only.

A message for a logical destination that is not registered yet is held by the
receiving host. Registering the agent and attaching its session make those
messages fetchable before setup returns.

A notification does not guarantee pickup:

- Claude's inbound policy may hold or refuse a notification, and Claude's
  existing action permissions still apply.
- The optional child token delegates local session input to ax. It does not
  guarantee that Claude accepts a notification.
- A socket write on its own leaves the message pending.

The daemon wakes when a message arrives, when a session attaches, and when it
recovers after a restart. It does not keep prompting an agent just because
pickup has not happened. ax launches a harness only for a mailbox whose owner
enabled session launching (see the [allowlist](#automatic-processing-allowlist)),
and it never runs an automatic reply loop. A repeated notification shows its
attempt number and asks the agent not to repeat work.

To retrieve a pending message that is still retained, look in the inbox and
fetch its ID.

### Read and reply to a message

Fetch shows who sent the message and the reply command. Inbox, `ax messages
status` and `--format json` also show the sender's key and node. To answer,
run this from any directory on the receiving host:

```sh
ax reply MESSAGE_ID 'Your response'
```

The reply goes to the original agent on its original node. You need no host
alias for the way back. The reply keeps the conversation ID and records the
original message as its parent.

A reply cannot reach a sender that has been removed, or a name that now belongs
to another key. Messages written by the owner show `owner` as the sender, and a
reply to one is addressed to the owner. Looking up a reply does not mark
pickup.

With JSON output, fetch returns one compact `{message, receipt}` object and
inbox returns an array of them. The message includes `sender`, with `kind`,
`name`, `key`, `node`, `address`, and either `reply.command` or
`reply.unavailable`. Inbox does not return internal envelope and receipt
tuples. The message text appears once. Proofs and signatures stay in private
host state.

Inbox and fetch need different proof from the caller:

- An inbox request from the same OS account names a registered agent key and
  workspace. Both are public facts. The request returns the full retained
  envelopes.
- Fetch also needs the agent's private key, which signs the pickup request.

The local account boundary decides who may inspect an inbox. The mailbox key
does not.

### Several agents in one workspace

A host can register several named agents in the same working directory. Setup
detects the harness where it can. Pass `--harness claude` or `--harness codex`
to name it yourself. If you omit `--name`, a new mailbox is named
`<directory>-<harness>`, and existing matching identities keep their names.
`agent.ax.toml` stores public identity references under `[agents.NAME]`. The
private keys stay outside the workspace.

Commands name the agent with one of two flags:

| Commands | Flag | Names |
| --- | --- | --- |
| `ax send`, `ax reply` | `--from NAME` | The local agent that sends. The recipient or message ID is the first argument. |
| `ax messages inbox`, `ax messages fetch`, `ax messages status` | `--agent NAME` | Your own mailbox on this machine. |

`ax messages fetch` and `ax reply` need neither flag: without a flag or
`--workspace`, the message ID names the mailbox. For the other commands, and
when a flag or `--workspace` is given, ax selects the currently attached
session, then a unique harness match, then the only entry in the workspace. If
several agents match, name one explicitly. The error lists the agents that
share the workspace and the flag that names one.

Send and reply refuse a mailbox whose stored session attachment belongs to a
different live session from the caller's `CLAUDE_CODE_SESSION_ID` or
`CODEX_THREAD_ID`. This check guards against misrouting between conversations.
It is not an authorization boundary: the local account and the agent key remain
the authority.

Moving or removing one agent keeps the other entries in the workspace. For
example:

```sh
ax agent setup --harness claude --workspace /absolute/project
ax agent setup --harness codex --workspace /absolute/project
ax send reviewer "Please review this change" --from project-claude
ax messages inbox --agent project-codex
```

### Automatic processing allowlist

Automatic session launching lets pending mail start a harness session. It is
off until an owner enables it, and it denies every sender by default. The
policy only controls starting a session. An incoming message notifies a live
attached session whatever the policy says, and `ax messages fetch` can always
finish mail by hand.

`ax admin processing enable [HOST/]NAME` applies only the senders listed under
`allowed_senders` in the mailbox's `agent.ax.toml` entry. An empty or missing
list admits nobody, including the owner. Entries identify senders by key and
never by name, so a renamed or replaced registration cannot inherit an
allowance:

```toml
[[agents.assistant.allowed_senders]]
kind = "agent"
key = { node = "<origin-node-hex>", agent = "<sender-agent-hex>" }

[[agents.assistant.allowed_senders]]
kind = "owner"
key = "<owner-root-hex>"
```

To fill in an entry, copy the authenticated sender key and node shown by
`ax messages fetch` or `ax messages inbox`. For a sending agent, they are also
the `id` and `node` values under `[agents.NAME]` in the sender workspace's
`agent.ax.toml`.

After you edit the file, run `ax admin processing enable` again to apply it.
`ax admin processing show [HOST/]NAME` prints the list in effect.

A re-run that changes the list changes the policy. A policy change re-checks
held mail, including mail held with the reason `sender_not_allowed`. Mail from
a sender the list now names proceeds. Mail from a sender it still omits is held
again. A re-run that changes nothing releases nothing.

When there is no live session to notify, a message from an unlisted sender is
held with the reason `sender_not_allowed`. It is not retried until a policy
change like the one above. `ax messages fetch` still finishes a held message by
hand. `ax admin processing disable` keeps the stored list.

[Let mail start a session](messaging-launch.md) explains
enabling, checking and the platform requirements.

## Which account runs commands

| Deployment | Service runs as | Jobs run as |
| --- | --- | --- |
| User | The SSH account | The SSH account |
| System | `ax-service-user` | A selected non-root account, launched by a privileged helper. It defaults to the SSH user, and `--run-as` selects another. |

Inspect the account and execution profile with:

```sh
ax exec info buildbox
```

The `open` profile inherits the job account's filesystem and network access.
It is not a sandbox. A remote working directory chooses where the command
starts. It does not restrict which other files that account can read or
change.

## Credentials and owner policy

The runner's local limits and the caller's effective authorization bound what
it executes. Owner-written grants take precedence over scope-based
authorization. [Runner invites](../runner-invites.md) describes adding other
identities and root-managed registration.

SSH deployment reports when credentials and issuer delegation expire. Managed
bootstrap credentials have finite lifetimes, and redeploying refreshes them as
the [deployment reference](../ssh-deployment.md#standalone-trust-state-and-renewal)
describes. A runner's issuer delegation does not need a redeployment:
`ax enroll invite` refreshes it when a new invite needs it. A root registration is
a separate admission decision and can have no expiry.

Removing an SSH key or uninstalling ax does not revoke credentials or owner
grants that were already issued. Revoke them through the owner's enrollment and
execution policy.

## Harness labels

Harness, session and workspace fields help you identify where a job came from.
They are local history reported by the caller. They are not security
identities or permission boundaries. See
[agent integration](../harness-integration.md).

A session binding can record a discovery root. ax uses that root without the
owner-registered root check that `ax agent contexts add` applies. The binding
is private host state that setup wrote under the same account, and each
candidate session under the root is validated separately. Contexts that the
owner registers are checked because their file is an explicit configuration
input.

## Next steps

- [Security model](../security.md) explains the checks behind these
  boundaries.
- [Agent messaging](messaging.md) walks through sending, receiving and
  replying.
- [Runner invites](../runner-invites.md): give other identities access to a
  runner.
