#!/usr/bin/env python3
"""Syn-based module-edge check for crates/ax/src (layering rules 5 and 9).

Parses every source file with syn, attributes each crate-rooted path, grouped
import, `super::` hop and `pub use` re-export to the top-level module it
appears in, and fails when an edge is not in the allowed list below. A regex
path scan is deliberately not used: grouped imports and re-exports slip past
it. `#[cfg(test)]`-gated items and test-only module files are excluded by a
cfg evaluation, not a substring match: an item that is production on any
platform is scanned. Macro token streams are scanned for crate-rooted
references; paths inside macro expansions beyond that are invisible to a
source pass and remain a review concern. Globs and unresolved paths fail the
check.

The allowed list is exactly the production module graph of crates/ax/src
checked in both
directions: every edge in the source must be declared, and every declared
row must match a real edge (no stale rows). References to crate-root items
(VERSION, command(), …) are not module edges and are ignored.

Pass --report to print the current edge set instead of enforcing.
"""
import os
from graphlib import CycleError, TopologicalSorter
import subprocess
import sys

ALLOWED = """
admin -> broker_client
admin -> deploy
admin -> enroll
admin -> exec
admin -> identity_bootstrap
admin -> messaging_cli
broker -> backoff
broker -> broker_client
broker -> credential_reload
broker -> enrollment_host
broker -> exec_protocol
broker -> journal
broker -> release_feed
broker -> root_maintenance
broker -> service_startup
broker -> workspace_host
broker_client -> exec_protocol
broker_client -> journal
broker_client -> library_logs
cli_main -> library_logs
credential_reload -> backoff
deploy -> deploy
deploy -> enrollment_host
deploy -> enrollment_publish
deploy -> exec
deploy -> identity_bootstrap
deploy -> operations
deploy -> origin
deploy -> release_feed
deploy -> runner_config
deploy -> shared
enroll -> enrollment_host
enroll -> enrollment_publish
enrollment_publish -> shared
enroll -> exec
enroll -> exec_protocol
enroll -> root_maintenance
enroll -> shared
exec -> broker
exec -> broker_client
exec -> enrollment_host
exec -> enrollment_publish
exec -> exec_protocol
exec -> journal
exec -> origin
exec -> workspace_client
identity_bootstrap -> profile_keys
identity_bootstrap -> runner_config
journal -> origin
key -> profile_keys
messaging_cli -> broker_client
messaging_cli -> deploy
messaging_cli -> exec
messaging_cli -> messaging_cli
messaging_cli -> profile_keys
messaging_cli -> runner_service
operations -> journal
operations -> origin
root_maintenance -> enrollment_publish
root_maintenance -> library_logs
root_maintenance -> root_maintenance
root_maintenance -> shared
runner_config -> runner_config
runner_service -> backoff
runner_service -> credential_reload
runner_service -> library_logs
runner_service -> enrollment_host
runner_service -> release_feed
runner_service -> runner_config
runner_service -> service_startup
runner_service -> workspace_host
service_startup -> workspace_host
trust -> profile_keys
trust -> shared
update -> operations
update -> release_feed
update -> service_startup
workspace_cli -> workspace_client
workspace_cli -> workspace_host
workspace_client -> broker_client
workspace_client -> exec_protocol
workspace_client -> workspace_host
workspace_host -> workspace_host
""".strip()


COMMAND_MODULES = {
    "admin", "cli_main", "deploy", "enroll", "exec", "key", "messaging_cli",
    "profile", "trust", "update", "workspace_cli",
}
ROLE_MODULES = {"broker", "runner_service"}


def check_direction() -> None:
    graph = TopologicalSorter()
    for row in ALLOWED.splitlines():
        source, target = row.split(" -> ")
        if source == target:
            continue
        if target in COMMAND_MODULES and source not in COMMAND_MODULES:
            sys.exit(f"module-edges: service code imports a command: {row}")
        if target in ROLE_MODULES and source not in COMMAND_MODULES:
            sys.exit(f"module-edges: only commands can import a process role: {row}")
        graph.add(source, target)
    try:
        tuple(graph.static_order())
    except CycleError as error:
        sys.exit(f"module-edges: dependency cycle: {' -> '.join(error.args[1])}")


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    manifest = os.path.join(root, "scripts/module_edges/Cargo.toml")
    src = os.path.join(root, "crates/ax/src")
    if not os.path.isdir(src):
        print(f"module-edges: {src} not found; is the script inside the repository?", file=sys.stderr)
        sys.exit(2)
    # `cargo run` locates the binary wherever the active target directory puts
    # it (repos with a shared target dir, CI, or the crate-local default).
    args = [
        "cargo", "run", "--quiet", "--release", "--locked",
        "--manifest-path", manifest, "--", src,
    ]
    if "--report" in sys.argv:
        args.append("--report")
    else:
        check_direction()
    check = subprocess.run(args, input=ALLOWED, text=True)
    sys.exit(check.returncode)


if __name__ == "__main__":
    main()
