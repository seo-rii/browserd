"""Linux process-tree observations for an explicitly requested local fixture run."""
from collections import defaultdict
from pathlib import Path
import os
import threading


def process_table():
    table = {}
    children = defaultdict(list)
    for entry in os.scandir("/proc"):
        if not entry.name.isdecimal():
            continue
        try:
            # comm can contain spaces and parentheses. The rest starts at kernel field 3.
            fields = (Path(entry.path) / "stat").read_text().rsplit(")", 1)[1].split()
            pid, ppid, started = int(entry.name), int(fields[1]), int(fields[19])
            table[pid] = (started, int(fields[11]) + int(fields[12]), int(fields[21]))
            children[ppid].append(pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return table, children


class ProcessSamples:
    def __init__(self, runtime_pid):
        table, _ = process_table()
        roots = {os.getpid()}
        if runtime_pid is not None:
            roots.add(runtime_pid)
        self.roots = {pid: table[pid][0] for pid in roots}
        self.seen = {}
        self.first = self.peak = self.last = None
        self.count = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.poll, daemon=True)
        self.take()

    def take(self):
        table, children = process_table()
        live = set()
        queue = [pid for pid, started in self.roots.items() if pid in table and table[pid][0] == started]
        missing = len(self.roots) - len(queue)
        while queue:
            pid = queue.pop()
            if pid not in live:
                live.add(pid)
                queue.extend(children[pid])
        rss = 0
        for pid in live:
            started, ticks, resident_pages = table[pid]
            identity = (pid, started)
            # Account only CPU observed after this batch began. Processes born after sample
            # zero begin at zero; a short child that ends between samples can be missed.
            previous = self.seen.setdefault(identity, [ticks if self.count == 0 else 0, ticks])
            previous[1] = max(previous[1], ticks)
            rss += resident_pages
        current = {"processes": len(live), "rss_bytes": rss * os.sysconf("SC_PAGE_SIZE"),
                   "missing_roots": missing}
        self.first = self.first or current
        self.last = current
        if self.peak is None or current["rss_bytes"] > self.peak["rss_bytes"]:
            self.peak = current
        self.count += 1

    def poll(self):
        while not self.stop.wait(1):
            self.take()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()
        self.take()

    def report(self):
        return {
            "scope": "fixture runner plus descendants and supplied local engine tree",
            "interval_seconds": 1, "samples": self.count,
            "first": self.first, "at_peak_rss": self.peak, "last": self.last,
            "sampled_cpu_seconds": round(sum(end - start for start, end in self.seen.values()) /
                                         os.sysconf("SC_CLK_TCK"), 2),
        }
