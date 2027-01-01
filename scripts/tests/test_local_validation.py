"""Exercise the local validation CLI without starting browsers or release runners."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "validation.py"
spec = importlib.util.spec_from_file_location("validation", SCRIPT)
validation = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = validation
spec.loader.exec_module(validation)
local = validation.local_validation


class LocalValidationTests(unittest.TestCase):
    def plan(self, *args):
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(validation.main([*args, "--plan"], {}), 0)
        return json.loads(output.getvalue())

    def test_local_plans_are_explicitly_nonqualifying(self):
        for tier in ("kernel", "soak"):
            with self.subTest(tier=tier):
                self.assertIs(self.plan(tier)["external_runner_required"], True)
                plan = self.plan(tier, "--local")
                self.assertEqual(plan["tier"], f"local-{tier}")
                self.assertIs(plan["external_runner_required"], False)
                self.assertIs(plan["qualification"], False)
                self.assertIsInstance(plan["commands"], list)
                if tier == "kernel":
                    commands = validation.build_plan("kernel", SCRIPT.parents[1])
                    self.assertEqual(plan["commands"], [{"name": c.name, "argv": list(c.argv)} for c in commands])
                else:
                    self.assertEqual(plan["duration_seconds"], 72 * 60 * 60)
                    short = self.plan("soak", "--local", "--duration-seconds", "5")
                    self.assertEqual(short["duration_seconds"], 5)

    def test_invalid_options_are_usage_errors(self):
        cases = [[tier, "--local"] for tier in ("fast", "adapter", "process")]
        cases += [["soak", "--duration-seconds", "5"], ["kernel", "--local", "--duration-seconds", "5"]]
        cases += [["soak", "--local", "--duration-seconds", value] for value in ("0", "-1", "1.5")]
        for args in cases:
            with self.subTest(args=args), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as error:
                    validation.main([*args, "--plan"], {})
                self.assertEqual(error.exception.code, 2)

    @patch.object(validation, "source_identity", return_value={"source_revision": None, "source_dirty": True})
    @patch.object(validation, "subprocess")
    def test_local_kernel_requires_chromium_even_with_runners(self, processes, _identity):
        processes.Popen.side_effect = AssertionError("blocked local validation launched a command")
        runners = {"BROWSERD_TRUSTED_VALIDATION": "1", "BROWSERD_KERNEL_RUNNER": sys.executable,
                   "BROWSERD_SOAK_RUNNER": sys.executable}
        for env in ({}, runners):
            with self.subTest(env=env), tempfile.TemporaryDirectory() as logs, redirect_stdout(StringIO()):
                self.assertEqual(validation.main(["kernel", "--local", "--log-dir", logs], env), 2)
                report = json.loads(next(Path(logs).glob("*/report.json")).read_text())
                self.assertEqual(report["tier"], "local-kernel")
                self.assertEqual(report["status"], "blocked")
                self.assertRegex(report["reason"], "BROWSERD_TEST_CHROMIUM|BROWSERD_CHROMIUM_ARTIFACT_ROOT")
                self.assertEqual(report["commands"], [])
                processes.Popen.assert_not_called()

    def test_missing_and_skipped_tests_never_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "test.log"
            for text in ("", "Ran 0 tests in 0.01s\n\nOK", "Ran 2 tests in 1s\nOK (skipped=1)"):
                log.write_text(text)
                with self.assertRaises(ValueError):
                    local.test_count(("python", "-m", "unittest"), log)
            log.write_text("Ran 23 tests in 2s\n\nOK\n")
            self.assertEqual(local.test_count(("python",), log), 23)
            target = "     Running tests/live.rs (target/debug/live)\n"
            summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 5 filtered out\n"
            argv = ("cargo", "test", "--test", "live", "--", "--ignored")
            for text in (target, target + summary.replace("1 passed", "0 passed"),
                         target + summary.replace("0 ignored", "1 ignored")):
                log.write_text(text)
                with self.assertRaises(ValueError):
                    local.test_count(argv, log)
            log.write_text(target + summary + summary)
            self.assertEqual(local.test_count(argv, log), 1)
            with self.assertRaises(ValueError):
                local.test_count((*argv, "--test", "other"), log)

    def test_chromium_shutdown_can_interrupt_cargo_headers_and_summaries(self):
        stderr = "[1228/135225.949740:ERROR:content/common/zygote.cc:320] Broken pipe (32)\n"
        argv = ("cargo", "test", "--test", "capture", "--test", "input", "--", "--ignored")
        first = ("     Running tests/capture.rs (target/debug/capture)\n"
                 "test result: ok. 2 passed; 0 failed; 0 ignored; 9 filtered out\n")
        second = ("     Running tests/input.rs (target/debug/input)\n"
                  "test result: ok. 7 passed; 0 failed; 0 ignored; 9 filtered out\n")
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "mixed-browser.log"
            for split in range(len(second)):
                mixed = first + second[:split] + stderr + second[split:]
                log.write_text(mixed)
                self.assertEqual(local.test_count(argv, log), 9)
                self.assertEqual(log.read_text(), mixed)
            for invalid in ("", second.replace("7 passed", "0 passed"),
                            second.replace("0 ignored", "1 ignored"),
                            second.replace("Running ", "Running[unknown]\n ")):
                log.write_text(first + stderr + invalid)
                with self.assertRaises(ValueError):
                    local.test_count(argv, log)

    @unittest.skipUnless(sys.platform == "linux", "Linux process accounting")
    def test_soak_runs_whole_rounds_after_build_and_bounds_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = {"commands": []}
            soak = local.Soak(10, report, root)
            commands = soak.steps(["build", "browser", "worker-faults"])
            self.assertEqual(next(commands), (0, "build"))
            report["commands"].append("build")
            with patch.object(local.time, "monotonic", return_value=100) as clock, \
                    patch.object(local, "session_usage", return_value=(0, 0)):
                for completed, finish in enumerate((106, 112)):
                    self.assertEqual(next(commands), (1, "browser"))
                    self.assertEqual(report["commands"], ["build"])
                    report["commands"].append("browser")
                    clock.return_value = finish
                    soak.complete({"name": "browser", "passed": 10, "pid": 99})
                    self.assertEqual(next(commands), (2, "worker-faults"))
                    self.assertEqual(report["soak"]["rounds"], completed)
                    report["commands"].append("worker-faults")
                    soak.complete({"name": "worker-faults", "passed": 3, "pid": 99})
                self.assertEqual(list(commands), [])
            self.assertEqual(report["soak"]["rounds"], 2)
            self.assertEqual(report["soak"]["elapsed_seconds"], 12)
            self.assertEqual(report["soak"]["passed_tests"], 26)
            self.assertEqual(report["soak"]["passed_by_workload"], {"browser": 20, "worker-faults": 6})
            self.assertIsNone(report["soak"]["round_peak_rss_slope_bytes_per_hour"])

    def test_peak_regression_tracks_decreases_and_skips_unsampled_rounds(self):
        report = {}
        soak = local.Soak(7200, report, Path("."))
        for elapsed, size in [(10, 900), (15, 0), (3610, 700), (7210, 500)]:
            soak.round_peak = size
            soak.record_peak(elapsed)
        self.assertEqual(report["soak"]["rss_samples"], 3)
        self.assertEqual(report["soak"]["round_peak_rss_slope_bytes_per_hour"], -200)

    @unittest.skipUnless(sys.platform == "linux", "Linux process accounting")
    def test_browser_process_group_is_counted_within_the_workload_session(self):
        with tempfile.TemporaryDirectory() as directory:
            # Match /proc/PID/stat, including a process name containing a closing paren.
            root = Path(directory)
            files = []
            for index, (state, group, sid) in enumerate((
                    ("S", 7, 7), ("R", 8, 7), ("Z", 8, 7), ("R", 9, 9))):
                path = root / str(index)
                path.write_text(f"{index} (child) test) {state} 1 {group} {sid} " + "0 " * 17 + "3")
                files.append(path)
            with patch.object(Path, "glob", return_value=files):
                self.assertEqual(local.session_usage(7), (2, 6 * os.sysconf("SC_PAGE_SIZE")))

    @unittest.skipUnless(sys.platform == "linux", "Linux process accounting")
    def test_failed_workload_cleans_up_child_in_another_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = ("import subprocess, sys\n"
                      "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], process_group=0)\n"
                      "raise SystemExit(7)")
            commands = [validation.Command("browser", (sys.executable, "-c", script), root)]
            _, report = validation.execute("local-kernel", commands, root, dict(os.environ))
            self.assertEqual(report["status"], "failed")
            command, = report["commands"]
            self.assertEqual(command["exit_code"], 7)
            self.assertTrue(command["session_clean"])
            self.assertEqual(local.session_usage(command["pid"]), (0, 0))
            with self.assertRaises(ValueError):
                local.cleanup_session(os.getsid(0))

    @unittest.skipUnless(sys.platform == "linux", "Linux process accounting")
    def test_local_soak_failure_stops_without_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = [validation.Command("build", (sys.executable, "-c", "pass", "--no-run"), root),
                        validation.Command("browser", (sys.executable, "-c", "raise SystemExit(7)"), root)]
            run, report = validation.execute("local-soak", commands, root, dict(os.environ),
                                             duration_seconds=10)
            self.assertEqual(report["status"], "failed")
            self.assertFalse(report["qualification"])
            self.assertFalse((run / "receipt.json").exists())
            self.assertEqual(report["soak"]["rounds"], 0)
            self.assertEqual(report["commands"][1]["exit_code"], 7)


if __name__ == "__main__":
    unittest.main()
