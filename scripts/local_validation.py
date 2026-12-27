"""Non-qualifying Linux browser checks. No deployment runner or receipt handling."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import time


def has_playwright() -> bool:
    return importlib.util.find_spec("playwright") is not None


def test_count(argv: tuple[str, ...], log: Path) -> int:
    """An unmatched Cargo filter and skipped Python suites both exit successfully."""
    text = log.read_text(errors="replace")
    if argv[:2] != ("cargo", "test"):
        ran = re.search(r"^Ran (\d+) tests? in ", text, re.M)
        if not ran or not int(ran[1]) or not re.search(r"^OK\s*\Z", text, re.M):
            raise ValueError("Python browser tests missing or skipped")
        return int(ran[1])
    # Some namespace tests launch their own test binary. Count the outer
    # summary for each Cargo target, not the child process a second time.
    groups = re.split(r"^\s*Running (?:unittests |tests/)", text, flags=re.M)[1:]
    if len(groups) != max(1, argv.count("--test")):
        raise ValueError("missing Cargo test target output")
    total = 0
    for group in groups:
        summaries = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;", group, re.M)
        if not summaries or not int(summaries[-1][0]) or ("--ignored" in argv and int(summaries[-1][1])):
            raise ValueError("required local Rust tests missing or skipped")
        total += int(summaries[-1][0])
    return total


def session_usage(sid: int) -> tuple[int, int]:
    """Include the fixture's separate Chromium process group in the Cargo session."""
    count = pages = 0
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            # comm may contain spaces and parentheses. Linux stat fields 3,
            # 6 and 24 identify process state, session ID and RSS.
            fields = path.read_bytes().rsplit(b")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if int(fields[3]) == sid and fields[0] != b"Z":
            count += 1
            pages += int(fields[21])
    return count, pages * os.sysconf("SC_PAGE_SIZE")


class Soak:
    """Repeat the complete workload, retaining one bounded set of logs and counters."""

    def __init__(self, seconds: int, report: dict, run_dir: Path):
        self.seconds = seconds
        self.report = report
        self.run_dir = run_dir
        self.metrics = report["soak"] = {
            "requested_seconds": seconds, "elapsed_seconds": 0, "rounds": 0, "passed_tests": 0,
            "peak_session_rss_bytes": 0, "peak_processes": 0,
        }

    def steps(self, commands):
        build, workload = commands
        yield 0, build
        self.started = time.monotonic()
        while True:
            del self.report["commands"][1:]
            yield 1, workload
            if time.monotonic() - self.started >= self.seconds:
                return

    def wait(self, process: subprocess.Popen, timeout: float) -> int:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, timeout)
            try:
                return process.wait(timeout=min(remaining, 1))
            except subprocess.TimeoutExpired:
                count, rss = session_usage(process.pid)
                m = self.metrics
                m["peak_session_rss_bytes"] = max(m["peak_session_rss_bytes"], rss)
                m["peak_processes"] = max(m["peak_processes"], count)

    def complete(self, entry: dict) -> None:
        # Browser shutdown may finish just after Cargo exits. Do not start
        # another workload while any live child from this round remains.
        deadline = time.monotonic() + 5
        while session_usage(entry["pid"])[0]:
            if time.monotonic() >= deadline:
                raise ValueError("browser processes still running after the soak round")
            time.sleep(0.1)
        stats = os.statvfs(self.run_dir)
        m = self.metrics
        m["rounds"] += 1
        m["passed_tests"] += entry["passed"]
        m["elapsed_seconds"] = round(time.monotonic() - self.started, 3)
        for key, value in (("min_disk_free_bytes", stats.f_bavail * stats.f_frsize),
                           ("min_inodes_free", stats.f_favail)):
            m[key] = min(m.get(key, value), value)
        if m["min_disk_free_bytes"] < 512 * 1024 * 1024 or (stats.f_files and m["min_inodes_free"] < 1024):
            raise ValueError("insufficient free space or inodes to continue the local soak")
