# Aster AgentXchange architecture invariants

These invariants describe the boundaries the ax codebase maintains. Each
rule names its implementation or enforcement point.

## Identity

1. Root and node keys are created by the identity layer (identity_bootstrap
   and the `ax key root|node` commands), by `ax trust` when a profile has no
   root yet (trust.rs:218-225), and by node provisioning, which generates
   the runner node key on both platforms (deploy/provision). The only other
   production writer under `keys/` is messaging::provisioning, which stores
   the registration grant and PIN records (messaging/provisioning.rs:208,
   220). *(identity_bootstrap.rs, profile_keys.rs, trust.rs, deploy/provision,
   messaging/provisioning.rs)*
2. A deploy-managed host refuses local setup, decided by the parsed transport
   mode and never by key presence. *(identity_bootstrap.rs)*
3. Device identity keys and runtime/provider credentials stay on the machine
   that owns them; they are never passed over the peer transport.

## Execution

4. Messaging submits work only through `ExecBackend`; the backend
   implementations own launch and supervision of submitted jobs (the Windows
   job-object supervisor and the Unix local backend). Two deliberate
   exceptions run helper processes directly: the hook adapter runs the
   registered hook executable, and harness discovery runs short-lived probe
   commands. *(messaging/execution, messaging/execution/windows/supervisor.rs,
   messaging/v1/adapters/hook, messaging/harness)*
5. Local command handlers select when to connect to or start the owner broker.
   The broker owns its process and socket lifecycle. The local Exec service
   starts job supervisors as part of execution. *(messaging_cli/handlers.rs,
   broker/mod.rs, ax-messaging/src/messaging/execution/target.rs)*
6. Each durable store has exactly one owning module; no module reads
   another's record format. *(journal, messaging v1 store, exec ledger)*

### Embedded storage

The Exec request ledger, grant cache, per-job state and workspace bindings use
redb. Their owning modules read and update records by stable keys such as
request IDs. The local broker uses the same Exec request ledger implementation.
The CLI also uses redb in
`$AX_HOME/exec-jobs/jobs.redb` for its operation records and cached node
observations. It holds a local file lock while updating those tables. The
supervisor uses a separate output spool for captured streams.

The operator job journal and messaging v1 store use Turso for indexed queries
over time, job state, recipient and conversation. Messaging commits state
transitions and their events in one database transaction. These query and
transaction shapes are the reason the stores use two engines. Each runs
embedded on the device that owns the records.

## Platform

7. Private files are created with restrictive permissions: the platform
   private helpers apply the DACL on Windows and mode 0700/0600 on Unix, and
   the unix-gated host and exec-local writers use 0600/0700. In
   cross-platform modules the journal, lock and credential writers
   (journal.rs, update/cache.rs, update/install.rs, deploy/bootstrap.rs,
   identity_bootstrap.rs, shared.rs, workspace_host.rs) apply mode 0600 on
   Unix only; on Windows they rely on the parent directory ACL where a
   private directory was created first and otherwise have no explicit
   protection — with DACL verification still pending for those paths. *(ax-platform/src/private.rs,
   ax-platform/src/windows.rs)*
8. One orchestration body per platform family; platform files supply
   transport only. *(messaging/harness/shared.rs)*

## Layering

9. Commands depend on application services and own argument parsing and
   display. Application services share protocol, storage and runtime modules.
   The owner broker and deployed runner both assemble those services through
   lower-level code. Production dependencies between top-level modules are
   acyclic. The module checker enforces that direction and exact agreement
   between the declared edges and the source on Unix and Windows.
   The ax binary composes `ax-messaging` and `aster-exec`. The Exec client
   and server share `aster-exec-contract`. Platform code exposes OS errors
   that the CLI translates at its boundary.
   *(scripts/check-module-edges.py, broker, runner_service, service_startup)*
10. The ax CLI and messaging harness read the same release-provided
    `AX_BUILD_VERSION`, falling back to their synchronized package version in
    development builds. The messaging harness sends it as the client version in
    the Codex RPC initialize handshake. Messaging RPC and configuration-format
    versions advance independently. *(workspace-versioning rule 3)*

## Process

Operator output and user-visible failures belong on the command's standard
streams. Services use structured tracing for diagnostics and emit critical
startup failures and authenticated Exec authorization refusals to the host's
captured stderr, independent of trace filters.

11. A blocked optional subsystem reports a diagnostic; ordinary messaging
    keeps running. *(runner_service, broker)*
12. A refused or unavailable dependency fails closed and names itself;
    silence is never treated as progress. *(fail-closed naming is per-site, e.g. deploy/bootstrap.rs:70-77)*

## Update

13. An update never makes the launcher point at a binary that cannot parse
    the local configuration: before the launcher switches, the incoming
    binary's configuration check runs against the deployed `server.json`
    (system deployments as the fixed service account `ax-service-user`, like
    the host itself), and a refusal aborts with instructions, leaving the
    previous version installed and active with the refused release kept for
    a node-side transition. The redeploy install step runs the same check in
    deploy mode and aborts on every refusal except the one shape the deploy's
    own Configure phase migrates after the switch: a standalone config whose
    retained ticket sits beside the credential the deployment writes and
    whose configuration still validates with the ticket removed (`merge`
    refuses a standalone change, a credential byte-unequal to the generated
    one, or a foreign ticket, so a replica-mode config's ticket or a renamed
    credential is not migratable); a refused shape Configure cannot migrate
    (the pre-v1 messaging section among them) aborts the install before the
    switch instead of stranding the node on the new binary. Deploy mode is
    passed only when Configure follows the switch (`--install-only` accepts
    no refusals: nothing migrates the ticket afterwards), and the check
    cannot compare the retained configuration's values against the owner's
    deploy record — the compared set (transport identity fields, runner
    fields, execution identity, messaging and issuer sections,
    `deploy/provision.rs` `preserve_owner_config`) refuses post-switch in
    `merge` with an explicit message naming the field.
    *(update/mod.rs preflight, runner_service/unix.rs check_config, deploy/install.sh)*
14. An incompatible configuration transition ships a node-side reset command
    carrying the migration: explicit (user-typed), reconcile-gated (refuses
    while exec jobs exist), archive-based (the old store moves, nothing is
    deleted), never running old and new receivers concurrently (stop before
    rewrite), and idempotently rerunnable for recovery (an interrupted reset
    is repaired by rerunning it). The reset itself is a Unix command; the
    command exists on Windows too and reports the redeploy path
    (`ax undeploy ssh --purge`, then deploy) — the named follow-up — so the
    legacy-config refusal's reset guidance resolves on every platform.
    *(messaging_cli/reset.rs, unix)*

The allowed-edge list in `scripts/check-module-edges.py` encodes the
module-edge aspects of rules 5 and 9; the release-candidate workflow runs
it, and the list is checked in both directions (undeclared edges and stale
rows both fail). Rule 11 is runtime behaviour and is deliberately not
script-enforced.
