#!/usr/bin/env python3
"""Compare immediate and idle-resumed ax transfers without restarting either host."""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import random
import statistics
import time
import uuid


spec = importlib.util.spec_from_file_location("workspace_benchmark", pathlib.Path(__file__).with_name("benchmark-workspace.py"))
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def run(args):
    bench = benchmark.Bench(args)
    metadata = {"arguments": vars(args), "remote_root": bench.remote,
                "client_binary_sha256": hashlib.file_digest(open(args.ax, "rb"), "sha256").hexdigest(),
                "harness_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                "shared_harness_sha256": hashlib.sha256(pathlib.Path(benchmark.__file__).read_bytes()).hexdigest(),
                "notes": ["No broker or runner restarts. No benchmark RPCs during idle intervals.",
                          "Other clients and background transport traffic are not suppressed; expiry is not asserted.",
                          "Equivalent edits use distinct fixture content per destination to avoid paired CAS reuse; pair order alternates.",
                          "OS caches are not flushed. Seed transfers and verification are outside timers.",
                          "Installed binary hashes identify tested code; checkout edits are not rebuilt."]}
    def save_metadata():
        (bench.output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")

    def runner():
        return bench.remote_python("""import hashlib,json,os,pathlib,subprocess
os.environ['XDG_RUNTIME_DIR']='/run/user/'+str(os.getuid())
os.environ['DBUS_SESSION_BUS_ADDRESS']='unix:path='+os.environ['XDG_RUNTIME_DIR']+'/bus'
pid=int(subprocess.check_output(['systemctl','--user','show','ax.service','--property=MainPID','--value'],text=True))
p=pathlib.Path('/proc')/str(pid)/'exe'
print(json.dumps({'pid':pid,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}))
""")

    try:
        metadata["connection_before"] = bench.ax(["exec", "info", args.node])[0]["connection"]
        metadata["runner_before"] = runner()
        metadata["broker_before"] = bench.broker_cpu()
        if not metadata["broker_before"]:
            raise RuntimeError("cannot identify existing broker")
        bench.remote_python("import pathlib,json,sys\npathlib.Path(sys.argv[1]).mkdir(mode=0o700)\nprint('{}')", bench.remote)
        save_metadata()
        source = bench.source
        warm_source = bench.output / "warm-source"
        warm_source.mkdir()
        for trial in range(args.repeats):
            destinations = {mode: f"{bench.remote}/{trial}-{mode}" for mode in ("immediate", "idle")}
            bench.remote_python("import pathlib,json,sys\nfor p in sys.argv[1:]: pathlib.Path(p).mkdir(mode=0o755,exist_ok=True)\nprint('{}')", *destinations.values(), f"{bench.remote}/keepwarm")
            previous = {}
            seeds = {mode: args.seed + trial * 2 + index for index, mode in enumerate(destinations)}
            for mode, destination in destinations.items():
                bench.fixture(seeds[mode])
                bench.transfer("ax", destination, "warm")
                previous[mode], _ = bench.verify(destination, bench.inventory(bench.source), None, "fresh")
            for scenario_index, scenario in enumerate(("unchanged", "small_edit", "large_middle_edit")):
                order = ("idle", "immediate") if (trial + scenario_index) % 2 == 0 else ("immediate", "idle")
                for mode in order:
                    bench.fixture(seeds[mode])
                    if scenario in ("small_edit", "large_middle_edit"):
                        p = bench.source / "small/0000.txt"
                        p.write_bytes(p.read_bytes() + b"small edit\n")
                        os.utime(p, ns=(1700000001000000000,) * 2)
                    if scenario == "large_middle_edit":
                        p = bench.source / "large.bin"
                        with p.open("r+b") as f:
                            f.seek(args.blob_mib * 1024 * 1024 // 2)
                            f.write(random.Random(seeds[mode] + 999).randbytes(4096))
                        os.utime(p, ns=(1700000002000000000,) * 2)
                    expected = bench.inventory(bench.source)
                    for p in bench.source.rglob("*"):
                        if p.is_file():
                            p.read_bytes()
                    # Refresh transfer traffic even if a previous pair ended with idle.
                    (warm_source / "warm.txt").write_text(uuid.uuid4().hex)
                    bench.source = warm_source
                    try:
                        bench.transfer("ax", f"{bench.remote}/keepwarm", "warm")
                    finally:
                        bench.source = source
                    idle_started = time.monotonic()
                    if mode == "idle":
                        deadline = idle_started + args.idle_seconds
                        next_update = idle_started
                        while time.monotonic() < deadline:
                            if time.monotonic() >= next_update:
                                print(f"trial {trial+1} {scenario}: idle {deadline-time.monotonic():.0f}s remaining", flush=True)
                                next_update = time.monotonic() + 30
                            time.sleep(min(1, max(0, deadline-time.monotonic())))
                    idle_elapsed = time.monotonic() - idle_started
                    result = bench.transfer("ax", destinations[mode], "warm")
                    broker = bench.broker_cpu()
                    if not broker or broker["pid"] != metadata["broker_before"]["pid"]:
                        raise RuntimeError("broker changed during benchmark")
                    actual, unchanged = bench.verify(destinations[mode], expected, previous[mode], scenario)
                    if scenario == "unchanged" and not all(unchanged.values()):
                        raise RuntimeError("unchanged destination was rewritten")
                    previous[mode] = actual
                    row = {"mode": mode, "trial": trial, "scenario": scenario, "fixture_seed": seeds[mode], "idle_elapsed_s": idle_elapsed,
                           "broker_pid": broker["pid"], "verified": True, "unchanged_metadata": unchanged, **result}
                    bench.rows.append(row)
                    with (bench.output / "samples.ndjson").open("a") as f:
                        f.write(json.dumps(row) + "\n")
                    print(f"{mode} t{trial+1} {scenario}: {result['elapsed_s']:.3f}s verified", flush=True)
        metadata["runner_after"] = runner()
        metadata["broker_after"] = bench.broker_cpu()
        metadata["connection_after"] = bench.ax(["exec", "info", args.node])[0]["connection"]
        if metadata["runner_before"] != metadata["runner_after"]:
            raise RuntimeError("runner changed during benchmark")
        if not metadata["broker_after"] or metadata["broker_before"]["pid"] != metadata["broker_after"]["pid"]:
            raise RuntimeError("broker changed during benchmark")
        metadata["client_binary_sha256_after"] = hashlib.file_digest(open(args.ax, "rb"), "sha256").hexdigest()
        if metadata["client_binary_sha256"] != metadata["client_binary_sha256_after"]:
            raise RuntimeError("client binary changed during benchmark")
        summary = []
        for scenario in ("unchanged", "small_edit", "large_middle_edit"):
            row = {"scenario": scenario}
            for mode in ("immediate", "idle"):
                values = [r["elapsed_s"] for r in bench.rows if r["scenario"] == scenario and r["mode"] == mode]
                row[mode] = {"median_s": statistics.median(values), "min_s": min(values), "max_s": max(values), "n": len(values)}
            summary.append(row)
        (bench.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2), flush=True)
    except Exception as error:
        (bench.output / "failure.json").write_text(json.dumps({"error": str(error)}, indent=2) + "\n")
        raise
    finally:
        save_metadata()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ax", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--remote-parent", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--idle-seconds", type=float, default=75)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--blob-mib", type=int, default=32)
    parser.add_argument("--files", type=int, default=300)
    parser.add_argument("--file-bytes", type=int, default=4096)
    parser.add_argument("--budget", type=int, default=120)
    args = parser.parse_args()
    if args.idle_seconds <= 60 or args.repeats < 1 or min(args.blob_mib, args.files, args.file_bytes) < 1 or not args.remote_parent.startswith("/"):
        parser.error("idle must exceed 60 seconds; positive repeat/fixture sizes and absolute remote parent required")
    args.ax = str(pathlib.Path(args.ax).resolve())
    args.seed = args.seed if args.seed is not None else uuid.uuid4().int
    args.ssh = "unused"
    run(args)
