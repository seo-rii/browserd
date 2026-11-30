"""Measure the stock Kitesurf service's Linux process memory across two fixture batches and idle."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from process_samples import process_table
from workloads import HERE, WORKLOADS, summarize

FIELDS = ("Rss", "Pss", "Pss_Anon", "Pss_File", "Pss_Shmem", "Anonymous")


def memory_bytes(rollup):
    result = {}
    for line in rollup.splitlines():
        name, sep, value = line.partition(":")
        if sep and name in FIELDS:
            count, unit = value.split()
            if unit != "kB":
                raise ValueError("unexpected smaps_rollup unit")
            result[name] = int(count) * 1024
    if set(result) != set(FIELDS):
        raise ValueError("required Linux smaps_rollup fields unavailable")
    return result


class ServiceProcesses:
    def __init__(self, root):
        self.root = root
        self.identities = {}
        table, _ = process_table()
        self.start = table[root][0]

    def snapshot(self):
        table, children = process_table()
        if self.root not in table or table[self.root][0] != self.start:
            raise ValueError("monitored stock service exited or was replaced")
        queue, seen, rows, others = [self.root], set(), {}, 0
        while queue:
            pid = queue.pop()
            if pid in seen:
                continue
            seen.add(pid)
            queue.extend(children[pid])
            proc = Path("/proc") / str(pid)
            try:
                role = Path(os.readlink(proc / "exe")).name
                if role not in ("node", "workerd"):
                    others += 1
                    continue
                identity = (pid, table[pid][0], role)
                if identity not in self.identities:
                    number = 1 + sum(key[2] == role for key in self.identities)
                    self.identities[identity] = f"{role}-{number}"
                rows[self.identities[identity]] = memory_bytes((proc / "smaps_rollup").read_text())
            except (FileNotFoundError, ProcessLookupError):
                continue
        if not any(key.startswith("workerd-") for key in rows):
            raise ValueError("could not observe a workerd process in the supplied service tree")
        return {"processes": rows, "other_descendants": others}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-pid", type=int, required=True, help="dedicated local Node/workerd service PID")
    parser.add_argument("--endpoint", required=True, help="dedicated stock CDP WebSocket on loopback")
    parser.add_argument("--runtime", required=True, help="observed local runtime and launch profile")
    parser.add_argument("--source-revision", required=True, help="observed revision of the prepared source checkout")
    parser.add_argument("--trials", type=int, default=25, help="sessions per workload in each of two batches")
    args = parser.parse_args()
    service = ServiceProcesses(args.runtime_pid)
    start = time.monotonic()
    report = {"scope": "local stock Kitesurf Node/workerd tree in bytes from Linux smaps_rollup",
              "runtime": args.runtime, "operator_source_revision": args.source_revision,
              "batches": [], "memory": []}

    def snapshot(phase):
        report["memory"].append({"phase": phase, "elapsed_seconds": round(time.monotonic() - start, 2),
                                 **service.snapshot()})

    snapshot("startup")
    for _ in range(2):
        command = [sys.executable, str(HERE / "probe.py"), "--backend", "kitesurf",
                   "--runtime", args.runtime, "--source-revision", args.source_revision,
                   "--endpoint", args.endpoint, "--trials", str(args.trials)]
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True)
        if result.returncode not in (0, 1):
            raise ValueError(f"fixture runner exited with {result.returncode}")
        batch = json.loads(result.stdout)
        report["fixture_sha256"] = batch["fixture_sha256"]
        if report.setdefault("cdp_version", batch["cdp_version"]) != batch["cdp_version"]:
            raise ValueError("CDP version changed between batches")
        group = {}
        for key in WORKLOADS:
            rows = batch["workloads"][key]
            if len(rows) != args.trials:
                raise ValueError("incomplete workload denominator")
            group[key] = {**summarize(rows), "target_removals_observed": sum(r["target_removal_observed"] for r in rows)}
        report["batches"].append(group)
        snapshot(f"after_batch_{len(report['batches'])}")
    last_close = time.monotonic()
    for seconds in (60, 120):
        time.sleep(max(0, last_close + seconds - time.monotonic()))
        snapshot(f"idle_{seconds}s")
    print(json.dumps(report, indent=2, sort_keys=True))
    if any(group[key]["passed"] != args.trials for group in report["batches"] for key in WORKLOADS):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
