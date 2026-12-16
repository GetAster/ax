# Journal database benchmark

Isolated comparison of redb 4.1.0, Turso 0.8.3 (the Rust engine, not libSQL) and
SQLite through rusqlite 0.41.0. This tool does not depend on ax or open its data.
Its own Cargo.lock keeps benchmark dependencies out of the production workspace.

Build from the repository root (use your configured Cargo launcher if applicable):

```sh
cargo build --release --target-dir target/cargo-build \
  --manifest-path tools/journal-bench/Cargo.toml --locked
rtk proxy python3 tools/journal-bench/run.py \
  --binary target/cargo-build/release/ax-journal-bench \
  --output .artifacts/journal-db-comparison
```

The output directory must not exist. The default run uses three rounds, each
with a fresh 2,000-row database, two warmup cycles and 20 measured cycles per
backend/mode. Backend order is shuffled deterministically each round. Timeouts
bound child processes. Each cycle performs the same five transactions:

1. Reserve a new immutable request.
2. Save its retry horizon.
3. Read and validate the reservation.
4. Save its job reference.
5. Scan and deserialize the journal, find that job and save terminal status.

All engines store the same synthetic JSON records under an indexed text key.
The scan deliberately retains the current ax lookup pattern. No real command
history or credentials are used. The read also uses a write transaction, as the
current ax journal does; this is a workload comparison, not each engine's best
possible schema or read API. No network requests occur between transactions.

`reopen` opens/closes for every transaction. `persistent` retains one database
and connection across cycles, representing an existing daemon owning storage.
Opening the retained handle and its final checkpoint/close are recorded
separately in verification metadata; they are not silently omitted from the
artifacts. Reopened SQL connections also reapply and verify durability settings.
SQL automatic checkpoints use engine defaults. Final checkpoints are explicit.

redb uses `Durability::Immediate`. Both SQL engines use WAL,
`synchronous=FULL` and `fullfsync=ON`; settings are read back and checked. This
compares explicit durable settings, not identical implementations of recovery,
checkpointing or filesystem flushes. It is not a power-loss certification.

After each case, reopen independently and verify the row count and every
completed run's terminal status. Separate SIGKILL checks leave one committed job
and one uncommitted row in a child process. Recovery must retain the job and
exclude the uncommitted row. These checks cover that specific crash boundary,
not concurrency, disk-full handling, fault injection or all ax retry invariants.

`summary.json`, `samples.ndjson` and `metadata.json` contain the results,
per-operation durations, verification records, source/lock/binary hashes and
platform. Raw child output is retained beside them. Measurements on a shared
host should be treated as indicative. This benchmark does not migrate ax's
storage or qualify a replacement database for production.
