#!/usr/bin/env python3
"""Bounded, isolated journal benchmarks. Never opens the real ax journal."""
import argparse
import hashlib
import json
import pathlib
import platform
import random
import selectors
import statistics
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument("--binary", type=pathlib.Path, required=True)
parser.add_argument("--output", type=pathlib.Path, required=True)
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--cycles", type=int, default=20)
parser.add_argument("--seed-rows", type=int, default=2000)
args = parser.parse_args()
binary = args.binary.resolve()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=False)
cases = [(engine, mode) for engine in ["redb", "turso", "sqlite"] for mode in ["reopen", "persistent"]]
samples = []
verifications = []
for round_id in range(args.rounds):
    order = list(cases)
    random.Random(261027 + round_id).shuffle(order)
    for engine, mode in order:
        directory = root / f"{round_id}-{engine}-{mode}"
        completed = subprocess.run([str(binary), engine, mode, str(directory), str(args.cycles + 2), str(args.seed_rows)], capture_output=True, text=True, timeout=60)
        (root / f"{directory.name}.stdout").write_text(completed.stdout)
        (root / f"{directory.name}.stderr").write_text(completed.stderr)
        if completed.returncode:
            raise RuntimeError(f"{engine}/{mode} failed: {completed.stderr}")
        for line in completed.stdout.splitlines():
            row = json.loads(line)
            row["round"] = round_id
            if row.get("kind") == "verification":
                verifications.append(row)
            else:
                row["warmup"] = row["cycle"] < 2
                samples.append(row)
        selected = [r["wall_ms"] for r in samples if r["round"] == round_id and r["backend"] == engine and r["mode"] == mode and not r["warmup"]]
        print(f"round {round_id + 1}: {engine}/{mode}: {statistics.median(selected):.2f} ms", flush=True)
        (root / "samples.ndjson").write_text("".join(json.dumps(r) + "\n" for r in samples))

crash_checks = []
for engine in ["redb", "turso", "sqlite"]:
    path = root / f"crash-{engine}.db"
    child = subprocess.Popen([str(binary), "crash-write", engine, str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=15):
                raise RuntimeError(f"{engine}: crash fixture did not become ready")
            line = child.stdout.readline().strip()
        if line != "pending":
            raise RuntimeError(f"{engine}: unexpected crash fixture output {line!r}")
        child.kill()
        child.communicate(timeout=10)
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate(timeout=10)
    checked = subprocess.run([str(binary), "crash-verify", engine, str(path)], capture_output=True, text=True, timeout=15)
    if checked.returncode:
        raise RuntimeError(f"{engine}: crash recovery failed: {checked.stderr}")
    crash_checks.append(dict(backend=engine, verified=True, result=checked.stdout.strip()))

summary = {}
for engine, mode in cases:
    selected = [r for r in samples if r["backend"] == engine and r["mode"] == mode and not r["warmup"]]
    times = sorted(r["wall_ms"] for r in selected)
    summary[f"{engine}/{mode}"] = dict(samples=len(times), median_ms=statistics.median(times), p95_ms=times[min(len(times)-1, int(len(times)*.95))], phase_median_ms=[statistics.median(r["phase_ms"][i] for r in selected) for i in range(5)])
metadata = dict(platform=platform.platform(), machine=platform.machine(), rounds=args.rounds, measured_cycles_per_round=args.cycles, warmup_cycles_per_round=2, seed_rows=args.seed_rows, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), verifications=verifications, crash_checks=crash_checks, engines=dict(redb="4.1.0",turso="0.8.3",rusqlite="0.41.0"), source_sha256=hashlib.sha256((pathlib.Path(__file__).parent/"src/main.rs").read_bytes()).hexdigest(), lock_sha256=hashlib.sha256((pathlib.Path(__file__).parent/"Cargo.lock").read_bytes()).hexdigest())
(root/"summary.json").write_text(json.dumps(summary, indent=2)+"\n")
(root/"metadata.json").write_text(json.dumps(metadata, indent=2)+"\n")
print(json.dumps(summary, indent=2))
