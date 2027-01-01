"""Non-qualifying Linux browser checks. No deployment runner or receipt handling."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import signal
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
    # Chrome can still be writing stderr as Cargo prints the next target.
    # Remove only timestamped Chrome records (including their own newline)
    # from the parsing copy, so a split header or summary is reassembled.
    text = re.sub(r"\[(?:\d+:\d+:)?\d{4}/\d{6}\.\d{6}:(?:INFO|WARNING|ERROR|FATAL|VERBOSE\d+):"
                  r"[^\]\n]+\][^\n]*\n", "", text)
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


def member_pages(path: Path, sid: int) -> int | None:
    try:
        # comm may contain spaces and parentheses. Linux stat fields 3,
        # 6 and 24 identify process state, session ID and RSS.
        fields = path.read_bytes().rsplit(b")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    if int(fields[3]) == sid and fields[0] != b"Z":
        return int(fields[21])
    return None


def session_usage(sid: int) -> tuple[int, int]:
    """Include the fixture's separate Chromium process group in the Cargo session."""
    count = pages = 0
    for path in Path("/proc").glob("[0-9]*/stat"):
        rss = member_pages(path, sid)
        if rss is not None:
            count += 1
            pages += rss
    return count, pages * os.sysconf("SC_PAGE_SIZE")


def cleanup_session(sid: int) -> bool:
    """Stop live descendants left in separate groups by a failed local command."""
    if sid <= 1 or sid == os.getsid(0):
        raise ValueError("refusing to terminate the caller's session")
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for path in Path("/proc").glob("[0-9]*/stat"):
            if member_pages(path, sid) is None:
                continue
            try:
                # Recheck ownership after pinning the process against PID reuse.
                fd = os.pidfd_open(int(path.parent.name))
                try:
                    if member_pages(path, sid) is not None:
                        signal.pidfd_send_signal(fd, sig)
                finally:
                    os.close(fd)
            except OSError:
                continue
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if not session_usage(sid)[0]:
                return True
            time.sleep(0.05)
    return not session_usage(sid)[0]


class Soak:
    """Repeat the complete workload, retaining one bounded set of logs and counters."""

    def __init__(self, seconds: int, report: dict, run_dir: Path):
        self.seconds = seconds
        self.report = report
        self.run_dir = run_dir
        self.metrics = report["soak"] = {
            "requested_seconds": seconds, "elapsed_seconds": 0, "rounds": 0, "passed_tests": 0,
            "peak_session_rss_bytes": 0, "peak_processes": 0,
            "rss_samples": 0, "round_peak_rss_slope_bytes_per_hour": None, "passed_by_workload": {},
        }
        self.mean_time = self.mean_peak = self.covariance = self.time_variance = 0.0

    def steps(self, commands):
        build, *workloads = commands
        if not workloads:
            raise ValueError("soak requires a workload")
        yield 0, build
        self.started = time.monotonic()
        while True:
            del self.report["commands"][1:]
            self.round_peak = 0
            self.round_passed = {}
            for index, command in enumerate(workloads, 1):
                self.last_in_round = index == len(workloads)
                yield index, command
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
                self.round_peak = max(self.round_peak, rss)
                m = self.metrics
                m["peak_session_rss_bytes"] = max(m["peak_session_rss_bytes"], rss)
                m["peak_processes"] = max(m["peak_processes"], count)

    def record_peak(self, elapsed: float) -> None:
        # Online least squares over round peaks. A global high-water mark can
        # only increase and would bias the slope. Skip unsampled rounds.
        if not self.round_peak:
            return
        m = self.metrics
        m["rss_samples"] += 1
        dx = elapsed - self.mean_time
        self.mean_time += dx / m["rss_samples"]
        self.mean_peak += (self.round_peak - self.mean_peak) / m["rss_samples"]
        self.time_variance += dx * (elapsed - self.mean_time)
        self.covariance += dx * (self.round_peak - self.mean_peak)
        if self.time_variance:
            m["round_peak_rss_slope_bytes_per_hour"] = round(3600 * self.covariance / self.time_variance)

    def complete(self, entry: dict) -> None:
        # Browser shutdown may finish just after Cargo exits. Do not start
        # another workload while any live child from this round remains.
        deadline = time.monotonic() + 5
        while session_usage(entry["pid"])[0]:
            if time.monotonic() >= deadline:
                raise ValueError("workload processes still running after the soak step")
            time.sleep(0.1)
        self.round_passed[entry["name"]] = entry["passed"]
        if not self.last_in_round:
            return
        stats = os.statvfs(self.run_dir)
        m = self.metrics
        m["rounds"] += 1
        m["passed_tests"] += sum(self.round_passed.values())
        totals = m["passed_by_workload"]
        for name, passed in self.round_passed.items():
            totals[name] = totals.get(name, 0) + passed
        elapsed = time.monotonic() - self.started
        m["elapsed_seconds"] = round(elapsed, 3)
        self.record_peak(elapsed)
        for key, value in (("min_disk_free_bytes", stats.f_bavail * stats.f_frsize),
                           ("min_inodes_free", stats.f_favail)):
            m[key] = min(m.get(key, value), value)
        if m["min_disk_free_bytes"] < 512 * 1024 * 1024 or (stats.f_files and m["min_inodes_free"] < 1024):
            raise ValueError("insufficient free space or inodes to continue the local soak")
