"""Compare fresh-session CDP fixture trials for the candidate and its Chromium fallback."""
import argparse
import gzip
import hashlib
import json
import math
from pathlib import Path
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SCHEMA = "browserd-cdp-workloads-v1"
# The scenario numbers refer to the qualification corpus in docs/kitesurf-feasibility.md.
WORKLOADS = {
    "document_lookup": (("navigate", "snapshot_node", "reload", "close_page"), (1, 2, 3)),
    "clipped_capture": (("navigate", "capture", "close_page"), (1, 4)),
    "fixture_text_input": (("navigate", "snapshot_node", "fill", "close_page"), (1, 2, 6)),
}


def summarize(samples):
    passed = sorted(row["elapsed_ms"] for row in samples if row["status"] == "passed")
    return {
        "trials": len(samples), "passed": len(passed),
        "failed": sum(row["status"] == "failed" for row in samples),
        "timeouts": sum(row["status"] == "timeout" for row in samples),
        "p95_success_ms": passed[math.ceil(0.95 * len(passed)) - 1] if passed else None,
    }


def compare(chromium, kitesurf, expected_trials):
    pin = json.loads((HERE / "runtime.json").read_text())["commit"]
    digest = hashlib.sha256((HERE / "fixture.html").read_bytes()).hexdigest()
    if type(expected_trials) is not int or not 1 <= expected_trials <= 1000:
        raise ValueError("expected 1 to 1000 trials per workload and engine")
    report = {
        "schema": SCHEMA, "fixture_sha256": digest,
        "scope": "local stock CDP; fresh connection and target; fixed synthetic page",
        "scenario_coverage": {
            "covered_by_local_fixture": [1, 2, 3, 4, 6],
            "outside_local_fixture": [5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
        },
        "production_evidence_required": [
            "browserd-approved actions and ledger", "tenant policy and network enforcement",
            "reclamation and complete runtime resource use", "canary routing and drain drill",
            "full corpus of 18 scenarios, 1000 repetitions and 72-hour mixed-workload soak",
        ],
        "engines": {}, "workload_gate": {},
    }
    for name, batch in [("chromium", chromium), ("kitesurf", kitesurf)]:
        if (not isinstance(batch, dict) or not isinstance(batch.get("workloads"), dict) or
                batch.get("schema") != SCHEMA or batch.get("backend") != name or
                batch.get("fixture_sha256") != digest or not batch.get("runtime") or
                set(batch.get("workloads", {})) != set(WORKLOADS)):
            raise ValueError(f"{name} evidence has the wrong schema, fixture or workload set")
        if name == "kitesurf" and batch.get("operator_source_or_image_revision") != pin:
            raise ValueError("candidate evidence must identify the pinned engine revision")
        engine = {field: batch[field] for field in ("runtime", "cdp_version")}
        if name == "kitesurf":
            engine["operator_source_or_image_revision"] = pin
        if "process_samples" in batch:
            engine["process_samples"] = batch["process_samples"]
        engine["workloads"] = {}
        report["engines"][name] = engine
        for key, rows in batch["workloads"].items():
            if not isinstance(rows, list) or len(rows) != expected_trials:
                raise ValueError(f"{name} {key} has an incomplete denominator")
            for row in rows:
                if (not isinstance(row, dict) or row.get("status") not in ("passed", "failed", "timeout")
                        or type(row.get("elapsed_ms")) not in (float, int)
                        or not math.isfinite(row["elapsed_ms"]) or row["elapsed_ms"] < 0):
                    raise ValueError(f"{name} {key} contains an invalid sample")
            if any(row["status"] == "passed" for row in rows):
                version = engine["cdp_version"]
                if (not isinstance(version, dict) or not version.get("product") or
                        not version.get("revision") or not version.get("protocolVersion") or
                        (version["revision"] == "@kitesurf") != (name == "kitesurf")):
                    raise ValueError(f"{name} observed an unexpected CDP engine identity")
            counts = summarize(rows)
            engine["workloads"][key] = counts
            if any("target_removal_observed" in row for row in rows):
                if any(type(row.get("target_removal_observed")) is not bool or
                       (row["status"] == "passed" and not row["target_removal_observed"]) for row in rows):
                    raise ValueError(f"{name} {key} has inconsistent target-removal observations")
                counts["target_removals_observed"] = sum(row["target_removal_observed"] is True for row in rows)
            if key == "fixture_text_input" and any("input_effect" in row for row in rows):
                if any(row.get("input_effect") not in ("not_dispatched", "observed", "unconfirmed") or
                       (row["status"] == "passed" and row["input_effect"] != "observed") for row in rows):
                    raise ValueError(f"{name} {key} has inconsistent input observations")
                counts["synthetic_input_effects"] = {state: sum(row["input_effect"] == state for row in rows)
                                                     for state in ("not_dispatched", "observed", "unconfirmed")}
            # Preserve the failed boundary and count without publishing process or browser output.
            for row in rows:
                if row["status"] != "passed":
                    reasons = engine["workloads"][key].setdefault("failure_boundaries", {})
                    boundary = row.get("boundary")
                    if boundary not in (*WORKLOADS[key][0], "session"):
                        raise ValueError(f"{name} {key} contains an unknown failure boundary")
                    reasons[boundary] = reasons.get(boundary, 0) + 1
        engine["scenarios_observed_in_all_trials"] = sorted({
            scenario for key, (_, coverage) in WORKLOADS.items()
            if engine["workloads"][key]["passed"] == expected_trials for scenario in coverage
        })
    for key, (_, coverage) in WORKLOADS.items():
        candidate = report["engines"]["kitesurf"]["workloads"][key]
        fallback = report["engines"]["chromium"]["workloads"][key]
        if fallback["passed"] != expected_trials:
            decision = "hold_fallback_unqualified"
        elif candidate["passed"] != expected_trials:
            decision = "keep_chromium_for_new_sessions"
        else:
            decision = "both_local_fixtures_passed"
        report["workload_gate"][key] = {"decision": decision, "scenarios": list(coverage)}
    return report


def read_batch(path):
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as source:
            return json.load(source)
    return json.loads(path.read_text())


def unavailable_candidate(trials):
    if not 1 <= trials <= 1000:
        raise ValueError("expected 1 to 1000 outage trials per workload")
    pin = json.loads((HERE / "runtime.json").read_text())["commit"]
    # A bound, non-listening socket prevents another local service claiming this port.
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        cmd = [sys.executable, str(HERE / "probe.py"), "--backend", "kitesurf", "--trials", str(trials),
               "--source-revision", pin, "--endpoint", f"ws://127.0.0.1:{port}/devtools/browser",
               "--runtime", "injected loopback CDP outage; reserved non-listening socket; no running candidate"]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
    if result.returncode != 1:
        raise ValueError("unavailable endpoint did not produce the expected failed workload batch")
    candidate = json.loads(result.stdout)
    if candidate.get("cdp_version") is not None or any(
            row.get("status") != "failed" or row.get("boundary") != "session"
            for rows in candidate["workloads"].values() for row in rows):
        raise ValueError("outage did not fail before CDP session setup")
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, required=True)
    candidate = parser.add_mutually_exclusive_group(required=True)
    candidate.add_argument("--kitesurf", type=Path)
    candidate.add_argument("--unavailable-candidate", action="store_true", help="exercise real refused CDP connections")
    parser.add_argument("--trials", type=int, required=True, help="expected trials per workflow and engine")
    args = parser.parse_args()
    try:
        batch = unavailable_candidate(args.trials) if args.unavailable_candidate else read_batch(args.kitesurf)
        report = compare(read_batch(args.chromium), batch, args.trials)
        if args.unavailable_candidate:
            report["fault_injection"] = "candidate CDP port reserved without a listener"
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"incomplete comparison: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(any(gate["decision"] != "both_local_fixtures_passed" for gate in report["workload_gate"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
