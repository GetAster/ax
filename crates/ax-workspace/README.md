# Ax workspace adapter

Ax's workspace adapter uses `ax-runtime`, the Aster Rust SDK (`aster-rpc`) and
the published `portal-transfer-sdk` registry package. The composed Portal native
artifact owns transfer engines and Portal policy. The exact registry pins live in
`../ax-runtime/Cargo.toml`; the sealed release's
`link.json` records its tested runtime identity. Ax does not compile Portal engine
crates or the private Aster Rust facade into the workspace adapter.

The broker retains native source and publication owners per source/receiver
pair. A source publication's binding is durably recorded before its native Bind
gate is approved. The runner holds its prepared destination directory open and
checks caller, source, receiver, directory identity and durability independently
of the untrusted reference. Native receipt and reference checks enforce the same
binding at execution. Source selection and dry-run planning execute in native
Portal; host capacity gates query the destination's actual filesystem.

A reverse push starts inside the incoming call's handler over that call's exact
transport (`with_caller_channel`); a forward pull starts over the existing
connection (`with_connection`), which the receive keeps until it ends. Neither
resolves or dials another connection to answer an incoming push. Each native transfer owns and releases its own session.
Dropping a caller's waiter does not cancel admitted work. Host policy withdrawal
requests cancellation and waits for the native worker outcome before returning.

`runtime::WorkspaceRuntime` durably binds a completed native Ready owner to one
preallocated Exec job. Partial outcomes and cancelled authority cannot authorize
launch. Ownership survives uncertain replies and remains held until the trusted
supervisor proves that exact job terminal. Lost status, cancellation receipts and
failed observations do not release it. Recovery uses the same native journal.

Live sessions do not retain immutable source captures. Exact retries recover
recorded outcomes; they do not recapture changed input or overwrite later job
edits. Session loss requires reconciliation before starting a new transfer ID.
Results distinguish delivered payload, local reuse, inventory work and audit
policy. Portal tree/node/grant authorization and root policy mutations remain
native policy operations; Ax owns its request, caller and filesystem admission.

From the repository root, run `cargo fetch --locked`, then
`python3 scripts/prepare-native.py --target <rust target>` (the commands are in
[BUILDING.md](../../BUILDING.md)). Set `PORTAL_TRANSFER_SEALED_DIR` to the
directory it prints before you build. See the [command guide](../../docs/workspaces.md).
