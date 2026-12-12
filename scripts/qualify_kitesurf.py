#!/usr/bin/env python3
"""Run the packaged-engine smoke fixture on a configured qualification host."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

sys.dont_write_bytecode = True
import package_release as release
import validation


def qualify(runtime: Path) -> dict:
    source = validation.source_identity(release.ROOT)
    release.source_policy({"dirty": source["source_dirty"], "revision": source["source_revision"]}, False)
    pin = json.loads(release.read_input(release.ROOT / "scripts/kitesurf/runtime.json"))
    runtime = runtime.absolute()

    def identity():
        return release.kitesurf_digest(release.kitesurf_entries(runtime, pin))

    before = identity()
    env = dict(os.environ, BROWSERD_WORKER_BACKENDS="kitesurf",
               BROWSERD_KITESURF_WORKERD=str(runtime / "workerd"),
               BROWSERD_KITESURF_CONFIG=str(runtime / "host/runtime.capnp"))
    started = time.monotonic()
    result = subprocess.run(["cargo", "test", "--locked", "--offline", "-p", "browser-worker", "--test",
                             "production_shard_factory", "--", "--ignored", "--exact", release.KITESURF_CASE],
                            env=env, cwd=release.ROOT, stdout=subprocess.PIPE, text=True, check=True)
    if f"test {release.KITESURF_CASE} ... ok" not in result.stdout.splitlines():
        raise release.PackageError("missing exact successful Kitesurf smoke case")
    if before != identity() or validation.source_identity(release.ROOT) != source:
        raise release.PackageError("source or packaged Kitesurf changed during the smoke test")
    return {**source, "schema_version": 1, "tier": "kitesurf", "status": "passed",
            "kernel_release": platform.release(), "machine": platform.machine(),
            "manifest_sha256": before, "probes": list(release.KITESURF_CHECKS),
            "commands": [{"name": release.KITESURF_CASE, "exit_code": 0,
                          "duration_seconds": time.monotonic() - started}]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = qualify(args.runtime)
        with args.output.open("x") as output:
            json.dump(report, output, sort_keys=True)
    except (OSError, ValueError, release.PackageError, subprocess.SubprocessError) as error:
        sys.exit(f"Kitesurf qualification failed ({type(error).__name__})")
