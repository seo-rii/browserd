import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from idle_memory import FIELDS, memory_bytes
from process_samples import ProcessSamples

from workloads import HERE, SCHEMA, WORKLOADS, compare, summarize


def batch(backend):
    result = {
        "schema": SCHEMA, "backend": backend, "runtime": "synthetic test",
        "fixture_sha256": hashlib.sha256((HERE / "fixture.html").read_bytes()).hexdigest(),
        "cdp_version": {"product": backend, "revision": "@kitesurf" if backend == "kitesurf" else "chromium",
                        "protocolVersion": "1.3"},
        "workloads": {key: [{"status": "passed", "elapsed_ms": 1}] for key in WORKLOADS},
    }
    if backend == "kitesurf":
        result["operator_source_or_image_revision"] = json.loads((HERE / "runtime.json").read_text())["commit"]
    return result


class WorkloadGateTests(unittest.TestCase):
    def test_success_latency_uses_nearest_rank_and_preserves_failed_denominator(self):
        rows = [{"status": "passed", "elapsed_ms": n} for n in range(1, 21)]
        rows += [{"status": "timeout", "elapsed_ms": 10000}, {"status": "failed", "elapsed_ms": 2}]
        self.assertEqual(summarize(rows), {"trials": 22, "passed": 20, "timeouts": 1, "failed": 1, "p95_success_ms": 19})

    def test_candidate_regression_and_unavailable_fallback_hold_the_affected_workload(self):
        baseline, candidate = batch("chromium"), batch("kitesurf")
        candidate["workloads"]["document_lookup"][0].update(status="timeout", boundary="snapshot_node")
        baseline["workloads"]["clipped_capture"][0].update(status="failed", boundary="capture")
        result = compare(baseline, candidate, 1)
        self.assertEqual(result["workload_gate"]["document_lookup"]["decision"], "keep_chromium_for_new_sessions")
        self.assertEqual(result["workload_gate"]["clipped_capture"]["decision"], "hold_fallback_unqualified")
        self.assertEqual(result["workload_gate"]["fixture_text_input"]["decision"], "both_local_fixtures_passed")
        self.assertEqual(result["engines"]["kitesurf"]["workloads"]["document_lookup"]["failure_boundaries"], {"snapshot_node": 1})
        self.assertIn(18, result["scenario_coverage"]["outside_local_fixture"])

    def test_missing_trials_wrong_revision_or_unknown_engine_prevent_a_verdict(self):
        baseline, candidate = batch("chromium"), batch("kitesurf")
        for field, value in (("operator_source_or_image_revision", "different"), ("workloads", {}),
                             ("cdp_version", {"revision": "chromium"})):
            changed = copy.deepcopy(candidate)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                compare(baseline, changed, 1)
        with self.assertRaises(ValueError):
            compare(baseline, candidate, 2)

    def test_process_samples_track_the_selected_tree_and_ignore_reused_runtime_pid(self):
        from collections import defaultdict
        import os
        pid = os.getpid()
        engine_pid, child_pid = pid + 100, pid + 200
        tables = [
            ({pid: (1, 200, 5), engine_pid: (3, 500, 30)}, defaultdict(list)),
            ({pid: (1, 220, 7), engine_pid: (3, 540, 32), child_pid: (4, 12, 6)},
             defaultdict(list, {engine_pid: [child_pid]})),
            ({pid: (1, 222, 5), engine_pid: (8, 2200, 200)}, defaultdict(list)),
        ]
        with patch("process_samples.process_table", side_effect=[tables[0], *tables]):
            sampler = ProcessSamples(engine_pid)
            sampler.take()
            sampler.take()
        report = sampler.report()
        self.assertEqual(report["samples"], 3)
        self.assertEqual(report["at_peak_rss"]["processes"], 3)
        self.assertEqual(report["last"]["missing_roots"], 1)
        self.assertEqual(report["last"]["rss_bytes"], 5 * os.sysconf("SC_PAGE_SIZE"))
        self.assertEqual(report["sampled_cpu_seconds"], round(74 / os.sysconf("SC_CLK_TCK"), 2))

    def test_smaps_requires_each_anonymous_file_and_shared_field_and_uses_bytes(self):
        body = "\n".join(f"{name}: {i + 1} kB" for i, name in enumerate(FIELDS))
        self.assertEqual(memory_bytes(body)["Pss_File"], 4096)
        with self.assertRaises(ValueError):
            memory_bytes(body.replace("Pss_Anon:", "Private_Dirty:"))
        with self.assertRaises(ValueError):
            memory_bytes(body.replace("kB", "mB"))


if __name__ == "__main__":
    unittest.main()
