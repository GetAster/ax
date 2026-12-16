#!/usr/bin/env python3
"""Compare ax, rsync and tar+scp on the same generated directory, then verify it."""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import random
import re
import resource
import shlex
import signal
import statistics
import subprocess
import time
import tomllib
import uuid


class CommandFailed(RuntimeError):
    def __init__(self, argv, code, out, err):
        super().__init__(f"command failed ({code}): {shlex.join(argv)}\n{err[-3000:]}")
        self.stderr = err


def process(argv, *, timeout=120, input=None, env=None):
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    child = subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             start_new_session=True, env=env)
    try:
        out, err = child.communicate(input, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGTERM)
        try:
            out, err = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate()
        raise RuntimeError(f"owned command exceeded {timeout}s: {argv[0]}\n{err[-1000:]}")
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    if child.returncode:
        raise CommandFailed(argv, child.returncode, out, err)
    return {"argv": argv, "stdout": out, "stderr": err, "elapsed_s": time.monotonic() - started,
            "foreground_user_s": usage.ru_utime - before.ru_utime,
            "foreground_system_s": usage.ru_stime - before.ru_stime}


def wait_for_quiet(max_load, quiet_seconds, timeout):
    """Load average is a screening proxy, not proof of an isolated host."""
    deadline = time.monotonic() + timeout
    quiet_since = None
    announced = False
    while True:
        now = time.monotonic()
        load = os.getloadavg()
        if load[0] <= max_load:
            if quiet_since is None:
                quiet_since = now
            if now - quiet_since >= quiet_seconds:
                return load
        else:
            quiet_since = None
        if now >= deadline:
            raise RuntimeError(f"Mac did not stay below load {max_load} for {quiet_seconds}s; no timed sample started")
        if not announced:
            print(f"Waiting for load <= {max_load} for {quiet_seconds}s (currently {load[0]:.2f})", flush=True)
            announced = True
        time.sleep(min(2, deadline - now))


def summarize_samples(rows, mode, scenario, method):
    matching = [r for r in rows if (r["mode"], r["scenario"], r["method"]) == (mode, scenario, method)]
    samples = [r["elapsed_s"] for r in matching if r["load_eligible"]]
    return {"median_s": statistics.median(samples) if samples else None,
            "min_s": min(samples) if samples else None,
            "max_s": max(samples) if samples else None,
            "n": len(samples), "excluded_for_load": len(matching) - len(samples),
            "enough_samples": len(samples) >= 3}


class Bench:
    def __init__(self, args):
        self.args = args
        self.output = pathlib.Path(args.output).resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        self.source = self.output / "source"
        self.source.mkdir()
        self.source.chmod(0o755)
        self.archive = self.output / "source.tar"
        self.remote = args.remote_parent.rstrip("/") + "/ax-workspace-benchmark-" + uuid.uuid4().hex[:12]
        self.env = dict(os.environ, AX_KEYSTORE=os.environ.get("AX_KEYSTORE", "file"))
        self.rows = []
        self.control = None
        self.master = None
        self.common = [args.ax, "--format", "json", "--harness", "codex", "--local-workspace", str(pathlib.Path.cwd())]
        self.ssh_options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "Compression=no"]

    def ax(self, args, **kwargs):
        result = process(self.common + args, env=self.env, timeout=self.args.budget, **kwargs)
        return (json.loads(result["stdout"]) if result["stdout"].strip() else None), result

    def observe(self, args, deadline):
        while time.monotonic() < deadline:
            try:
                return self.ax(args)[0]
            except CommandFailed as error:
                transient = False
                for line in reversed(error.stderr.splitlines()):
                    try:
                        failure = json.loads(line).get("error", {}).get("details", {}).get("exec", {})
                    except (ValueError, AttributeError):
                        continue
                    if failure.get("code") == "supervisor_unavailable" and failure.get("retryable") is True:
                        transient = True
                        break
                if not transient:
                    raise
                time.sleep(0.1)
        raise RuntimeError("observation budget exhausted; recover the existing job, do not resubmit")

    def remote_python(self, code, *args):
        request = str(uuid.uuid4())
        receipt, _ = self.ax(["exec", "run", "--node", self.args.node, "--cwd", self.args.remote_parent,
                              "--request-id", request, "--stdin", "--", "/usr/bin/python3", "-", *args], input=code)
        job = receipt["job_id"]
        deadline = time.monotonic() + self.args.budget
        while time.monotonic() < deadline:
            status = self.observe(["exec", "status", job], deadline)
            if status["state"] in ("succeeded", "failed", "cancelled", "timed_out", "lost"):
                chunks = []
                cursor = 0
                while time.monotonic() < deadline:
                    output = self.observe(["exec", "output", job, "--cursor", str(cursor)], deadline)
                    chunks.extend(output["chunks"])
                    if output["eof"]:
                        break
                    if output["next_cursor"] == cursor:
                        time.sleep(0.1)
                    cursor = output["next_cursor"]
                else:
                    raise RuntimeError(f"output budget exhausted; recover existing job {job}")
                text = b"".join(base64.b64decode(c["bytes"]) for c in chunks if c["stream"] == "stdout").decode()
                errors = b"".join(base64.b64decode(c["bytes"]) for c in chunks if c["stream"] == "stderr").decode()
                if status["state"] != "succeeded" or status["exit_code"] != 0:
                    raise RuntimeError(f"verification/control job {job}: {status['state']}\n{errors}")
                return json.loads(text)
            time.sleep(0.1)
        raise RuntimeError(f"control job observation budget exhausted; recover existing job {job}")

    def inventory(self, path, remote=False):
        code = """import pathlib,hashlib,json,sys
root=pathlib.Path(sys.argv[1]); result={}
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
 return h.hexdigest()
for p in sorted(root.rglob('*')):
 if p.relative_to(root).parts[0] == '.portal-sync': continue
 s=p.stat(); row={'mode':s.st_mode&0o777,'mtime_ns':s.st_mtime_ns,'inode':s.st_ino,'ctime_ns':s.st_ctime_ns}
 if p.is_file(): row.update(kind='file',size=s.st_size,sha256=digest(p))
 elif p.is_dir(): row.update(kind='directory')
 else: raise RuntimeError('unsupported fixture entry')
 result[str(p.relative_to(root))]=row
print(json.dumps(result))
"""
        if remote:
            return self.remote_python(code, path)
        return json.loads(process(["python3", "-c", code, str(path)])["stdout"])

    def verify(self, destination, expected, previous, scenario):
        actual = self.inventory(destination, True)
        if set(actual) != set(expected):
            raise RuntimeError(f"destination entries differ from source: extra={sorted(set(actual)-set(expected))}, missing={sorted(set(expected)-set(actual))}")
        for path, row in expected.items():
            for field in ("kind", "mode", "mtime_ns", "size", "sha256"):
                if actual[path].get(field) != row.get(field):
                    raise RuntimeError(f"verification failed: {path} {field}: {actual[path].get(field)} != {row.get(field)}")
        unchanged = None
        if scenario == "unchanged":
            unchanged = {"same_inodes": all(actual[p]["inode"] == previous[p]["inode"] for p in actual),
                         "same_ctimes": all(actual[p]["ctime_ns"] == previous[p]["ctime_ns"] for p in actual)}
        return actual, unchanged

    def ssh(self, mode):
        extra = ["-o", "ControlPath=" + self.control] if mode == "warm" else ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
        return ["ssh", *self.ssh_options, *extra]

    def start_master(self):
        self.control = "/tmp/axb-" + uuid.uuid4().hex[:16]
        argv = ["ssh", *self.ssh_options, "-M", "-N", "-S", self.control,
                "-o", "ControlPersist=no", self.args.ssh]
        self.master = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.master.poll() is not None:
                raise RuntimeError("SSH master exited before becoming ready")
            if pathlib.Path(self.control).exists():
                process(["ssh", "-S", self.control, "-O", "check", self.args.ssh], timeout=5)
                return
            time.sleep(0.05)
        raise RuntimeError("SSH master startup exceeded 15s")

    def close_master(self):
        if self.master is None:
            return
        try:
            process(["ssh", "-S", self.control, "-O", "exit", self.args.ssh], timeout=5)
        finally:
            try:
                self.master.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.master.pid, signal.SIGTERM)
                self.master.wait(timeout=5)
            self.master = None

    def fixture(self, seed):
        rng = random.Random(seed)
        (self.source / "small").mkdir(exist_ok=True)
        (self.source / "small").chmod(0o755)
        (self.source / "large.bin").write_bytes(rng.randbytes(self.args.blob_mib * 1024 * 1024))
        for i in range(self.args.files):
            header = f"fixture {seed} file {i}\n"
            data = (header + "ordinary source text\n" * (self.args.file_bytes // 21 + 2)).encode()[:self.args.file_bytes]
            (self.source / "small" / f"{i:04}.txt").write_bytes(data)
        for p in sorted(self.source.rglob("*"), reverse=True):
            p.chmod(0o755 if p.is_dir() else 0o644)
            os.utime(p, ns=(1700000000000000000, 1700000000000000000))

    def broker_cpu(self):
        try:
            status, _ = self.ax(["exec", "daemon", "status"])
            pid = status.get("pid")
            if not pid:
                return None
            fields = process(["ps", "-p", str(pid), "-o", "time=", "-o", "rss="])["stdout"].split()
            parts = fields[0].split(":")
            seconds = sum(float(part) * 60 ** i for i, part in enumerate(reversed(parts)))
            return {"pid": pid, "cpu_s": seconds, "rss_sample_kib": int(fields[1])}
        except (RuntimeError, ValueError):
            return None

    def transfer(self, method, destination, mode):
        if method in ("ax", "ax_durable"):
            if mode == "cold":
                owner = self.broker_cpu()
                self.ax(["exec", "daemon", "stop"])
                if owner:
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        try:
                            os.kill(owner["pid"], 0)
                        except ProcessLookupError:
                            break
                        time.sleep(0.05)
                    else:
                        raise RuntimeError("stopped broker has not exited; no replacement started")
            before = self.broker_cpu() if mode == "warm" else None
            transfer_id = str(uuid.uuid4())
            receipt, result = self.ax(["workspace", "push", "--node", self.args.node,
                                       "--source", str(self.source), "--directory", "--to", destination, "--id", transfer_id,
                                       "--durability", "durable" if method == "ax_durable" else getattr(self.args, "durability", "reconstructible")])
            if receipt["state"] != "complete":
                raise RuntimeError(f"transfer {transfer_id} did not complete")
            if receipt.get("adapter") != "portal-transfer":
                raise RuntimeError("benchmark requires the direct portal-transfer adapter on both sides")
            after = self.broker_cpu()
            result["receipt"] = receipt
            result["broker_rss_sample_kib"] = after["rss_sample_kib"] if after else None
            result["broker_cpu_shared_s"] = (after["cpu_s"] - before["cpu_s"] if before and after and before["pid"] == after["pid"] else after["cpu_s"] if after and mode == "cold" else None)
            return result
        if method in ("rsync", "rsync_fsync"):
            result = process(["rsync", "-a", "--no-owner", "--no-group", "--stats", *(["--fsync"] if method == "rsync_fsync" else []), "-e", shlex.join(self.ssh(mode)),
                              str(self.source) + "/", self.args.ssh + ":" + destination + "/"], timeout=self.args.budget)
            fields = {"rsync_file_bytes": r"Total transferred file size: ([0-9,]+)",
                      "rsync_protocol_sent_bytes": r"Total bytes sent: ([0-9,]+)",
                      "rsync_protocol_received_bytes": r"Total bytes received: ([0-9,]+)"}
            for key, pattern in fields.items():
                match = re.search(pattern, result["stdout"])
                result[key] = int(match[1].replace(",", "")) if match else None
            return result
        started = time.monotonic()
        steps = [process(["tar", "-cf", str(self.archive), "-C", str(self.source), "."], timeout=self.args.budget)]
        options = self.ssh(mode)[1:]
        remote_archive = destination + ".tar"
        steps.append(process(["scp", *options, str(self.archive), self.args.ssh + ":" + remote_archive], timeout=self.args.budget))
        command = shlex.join(["tar", "--delay-directory-restore", "-xpf", remote_archive, "-C", destination])
        steps.append(process([*self.ssh(mode), self.args.ssh, command], timeout=self.args.budget))
        return {"elapsed_s": time.monotonic() - started, "archive_bytes": self.archive.stat().st_size,
                "foreground_user_s": sum(s["foreground_user_s"] for s in steps),
                "foreground_system_s": sum(s["foreground_system_s"] for s in steps), "steps": steps}

    def run(self):
        info, _ = self.ax(["exec", "info", self.args.node])
        remote_tools = self.remote_python("""import json,platform,subprocess,sys,pathlib
root=pathlib.Path(sys.argv[1]); root.mkdir(mode=0o700)
print(json.dumps({'platform':platform.platform(),'rsync':subprocess.check_output(['rsync','--version'],text=True).splitlines()[0],'tar':subprocess.check_output(['tar','--version'],text=True).splitlines()[0]}))
""", self.remote)
        metadata = {"arguments": vars(self.args), "remote_root": self.remote, "connection": info["connection"],
                    "remote_tools": remote_tools, "client_platform": os.uname().sysname,
                    "client_binary_sha256": hashlib.file_digest(open(self.args.ax, "rb"), "sha256").hexdigest(),
                    "server_binary_sha256": self.args.server_sha256, "build_profile":self.args.build_profile,
                    "harness_sha256":hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                    "native_runtime": (json.loads((pathlib.Path(sealed_dir)/"link.json").read_text())
                                       if (sealed_dir := os.environ.get("PORTAL_TRANSFER_SEALED_DIR")) else None),
                    "public_api":"portal-transfer-sdk live transfer over Aster Rust SDK connections",
                    "cargo_lock_sha256":hashlib.sha256(pathlib.Path('Cargo.lock').read_bytes()).hexdigest(),
                    **{f"{name.replace('-', '_')}_version": next(p['version'] for p in tomllib.loads(pathlib.Path('Cargo.lock').read_text())['package'] if p['name']==name)
                       for name in ('portal-transfer-sdk', 'aster-rpc')},
                    "rsync": process(["rsync", "--version"])["stdout"].splitlines()[0],
                    "tar": process(["tar", "--version"])["stdout"].splitlines()[0],
                    "ssh": process(["ssh", "-V"])["stderr"].strip(),
                    "measurement_policy": {"screen_only": self.args.screen, "minimum_samples": 3,
                        "max_load_1m": self.args.max_load, "quiet_seconds": self.args.quiet_seconds,
                        "quiet_timeout_seconds": self.args.quiet_timeout, "logical_cpus": os.cpu_count()},
                    "notes": ["Load average screens contention; it does not prove CPU, disk or network isolation.",
                              "Samples crossing the load ceiling are retained but excluded from comparison summaries.",
                              "OS caches are not flushed. Input reads are warmed equally before each method.",
                              "cold means a fresh ax broker/connection or a new SSH connection; warm SSH uses an owned ControlMaster.",
                              "Verification of SHA256, mode and nanosecond mtime is outside the transfer timer for all methods; ax checks delivered content internally; unchanged files use filesystem identity and timestamps unless audited.",
                              "Foreground CPU excludes the ax broker. Broker CPU samples are shared process diagnostics, not exclusive transfer accounting.",
                              "rsync protocol bytes, tar archive size and ax decoded fetched payload are distinct units; no exclusive QUIC wire byte claim.",
                              "Workspace root metadata and the SDK-owned .portal-sync staging directory are excluded; selected files/subdirectories must match exactly.",
                              "One initial LAN baseline does not close the SDK performance gate."]}
        (self.output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        methods = self.args.methods.split(",")
        scenarios = ["fresh", "unchanged", "small_edit", "large_middle_edit"]
        for mode_index, mode in enumerate(self.args.modes.split(",")):
            if mode == "warm":
                self.start_master()
                self.ax(["exec", "info", self.args.node])
            try:
                for trial in range(self.args.repeats):
                    self.fixture(self.args.seed + mode_index * 1000000 + trial)
                    destinations = {m: f"{self.remote}/{mode}-{trial}-{m}" for m in methods}
                    self.remote_python("import pathlib,json,sys\nfor p in sys.argv[1:]: pathlib.Path(p).mkdir(mode=0o755)\nprint('{}')", *destinations.values())
                    previous = {}
                    for scenario_index, scenario in enumerate(scenarios):
                        if scenario == "small_edit":
                            p = self.source / "small/0000.txt"
                            p.write_bytes(p.read_bytes() + b"small edit\n")
                            os.utime(p, ns=(1700000001000000000, 1700000001000000000))
                        if scenario == "large_middle_edit":
                            with (self.source / "large.bin").open("r+b") as f:
                                f.seek(self.args.blob_mib * 1024 * 1024 // 2)
                                f.write(random.Random(999 + trial).randbytes(4096))
                            os.utime(self.source / "large.bin", ns=(1700000002000000000, 1700000002000000000))
                        expected = self.inventory(self.source)
                        order = methods[(trial + scenario_index) % len(methods):] + methods[:(trial + scenario_index) % len(methods)]
                        if "ax" in order and "ax_durable" in order:
                            first, second = sorted([order.index("ax"), order.index("ax_durable")])
                            pair = ["ax", "ax_durable"] if (trial + scenario_index) % 2 == 0 else ["ax_durable", "ax"]
                            order[first], order[second] = pair
                        for method in order:
                            # Equalize the source's page-cache opportunity before timing.
                            for p in self.source.rglob("*"):
                                if p.is_file():
                                    with p.open("rb") as f:
                                        while f.read(1024 * 1024): pass
                            load_before = wait_for_quiet(self.args.max_load, self.args.quiet_seconds, self.args.quiet_timeout)
                            result = self.transfer(method, destinations[method], mode)
                            load_after = os.getloadavg()
                            load_eligible = load_after[0] <= self.args.max_load
                            if method in ("ax", "ax_durable") and scenario == "fresh" and result["receipt"]["reused_bytes"] != 0:
                                raise RuntimeError("fresh fixture unexpectedly reused receiver content; choose a new recorded seed")
                            actual, unchanged = self.verify(destinations[method], expected, previous.get(method), scenario)
                            if method in ("ax", "ax_durable", "rsync", "rsync_fsync") and scenario == "unchanged" and not all(unchanged.values()):
                                raise RuntimeError(f"{method} rewrote unchanged files")
                            previous[method] = actual
                            row = {"mode": mode, "trial": trial, "scenario": scenario, "method": method,
                                   "verified": True, "unchanged_metadata": unchanged, "source_bytes": sum(v.get("size", 0) for v in expected.values()),
                                   "load_average": load_after, "load_before": load_before,
                                   "load_after": load_after, "load_eligible": load_eligible, **result}
                            self.rows.append(row)
                            with (self.output / "samples.ndjson").open("a") as f:
                                f.write(json.dumps(row) + "\n")
                            print(f"{mode:4} t{trial+1} {scenario:18} {method:7} {result['elapsed_s']:.3f}s verified load={load_before[0]:.2f}/{load_after[0]:.2f} eligible={load_eligible}", flush=True)
            finally:
                self.close_master()
        summary = []
        for mode in self.args.modes.split(","):
            for scenario in scenarios:
                row = {"mode": mode, "scenario": scenario}
                for method in methods:
                    row[method] = summarize_samples(self.rows, mode, scenario, method)
                row["comparison_ready"] = not self.args.screen and all(row[m]["enough_samples"] for m in methods)
                summary.append(row)
        (self.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
        print("Evidence:", self.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ax", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--ssh", required=True)
    parser.add_argument("--remote-parent", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--build-profile", choices=["release","development","unknown"], default="unknown")
    parser.add_argument("--server-sha256")
    parser.add_argument("--modes", default="cold,warm")
    parser.add_argument("--methods", default="ax,rsync,tar_scp")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--screen", action="store_true", help="Allow fewer than three repeats; never mark results comparison-ready")
    parser.add_argument("--max-load", type=float, default=6.0, help="Maximum local one-minute load before/after a timed sample")
    parser.add_argument("--quiet-seconds", type=float, default=15, help="Require the load ceiling continuously before each sample")
    parser.add_argument("--quiet-timeout", type=float, default=300, help="Bound waiting for a quieter local host")
    parser.add_argument("--blob-mib", type=int, default=32)
    parser.add_argument("--files", type=int, default=300)
    parser.add_argument("--file-bytes", type=int, default=4096)
    parser.add_argument("--durability", choices=["reconstructible", "durable"], default="reconstructible")
    parser.add_argument("--budget", type=int, default=120)
    args = parser.parse_args()
    if any(mode not in ("cold", "warm") for mode in args.modes.split(",")) or args.repeats < 1:
        parser.error("choose cold and/or warm modes with at least one repeat")
    if args.repeats < 3 and not args.screen:
        parser.error("comparisons require at least three repeats; use --screen for exploratory samples")
    if not (0 < args.max_load < float("inf")) or not (0 <= args.quiet_seconds < float("inf")) or not (0 < args.quiet_timeout < float("inf")) or args.quiet_timeout < args.quiet_seconds:
        parser.error("choose finite positive load/timeout values, with timeout >= nonnegative quiet duration")
    if not args.remote_parent.startswith("/") or args.blob_mib < 1 or args.files < 1:
        parser.error("an absolute remote parent and positive fixture sizes are required")
    if not set(args.methods.split(",")).issubset({"ax", "ax_durable", "rsync", "rsync_fsync", "tar_scp"}):
        parser.error("unknown benchmark method")
    if args.seed is None: args.seed = uuid.uuid4().int
    args.ax = str(pathlib.Path(args.ax).resolve())
    bench = Bench(args)
    try:
        bench.run()
    except Exception as error:
        (bench.output / "failure.json").write_text(json.dumps({"error":str(error)}, indent=2) + "\n")
        raise
    finally:
        bench.close_master()


if __name__ == "__main__":
    main()
