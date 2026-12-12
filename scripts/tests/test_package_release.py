"""Offline filesystem tests: no compiler, package installation, or services are started."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "package_release.py"
spec = importlib.util.spec_from_file_location("package_release", SCRIPT)
release = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = release
spec.loader.exec_module(release)


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def chromium_artifact(self, *, catalog=None, extra_files=None):
        artifact = self.root / "artifact"
        artifact.mkdir(exist_ok=True)
        resources = {"chrome-headless-shell": b"pinned", "icudtl.dat": b"approved ICU",
                     "locales/ko.pak": b"approved locale pack"}
        resources.update(extra_files or {})
        if catalog is None:
            catalog = {"schema_version": 1, "icu_data": "icudtl.dat",
                       "locales": [{"locale": "ko-KR", "pak": "locales/ko.pak"}],
                       "time_zones": ["Asia/Seoul", "UTC"]}
        raw_catalog = json.dumps(catalog, sort_keys=True).encode()
        resources["native-process-profiles.json"] = raw_catalog
        identity = {"binary_digest": hashlib.sha256(resources["chrome-headless-shell"]).hexdigest(),
                    "product_version": "HeadlessChrome/153.0.8010.12", "chromium_revision": "1" * 40,
                    "launch_profile_digest": hashlib.sha256(raw_catalog).hexdigest()}
        identity.update({name: "a" * 64 for name in (
            "browser_protocol_schema_digest", "js_protocol_schema_digest", "extension_bundle_digest",
            "font_bundle_digest", "certificate_runtime_bundle_digest")})
        manifest = {"identity": identity, "files": [
            {"relative_path": name, "digest": hashlib.sha256(data).hexdigest()}
            for name, data in resources.items()]}
        for name, data in resources.items():
            path = artifact / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        (artifact / "compatibility.json").write_text(json.dumps(manifest))
        return artifact, manifest, resources

    def test_archive_order_timestamps_permissions_and_bytes_are_deterministic(self):
        first = self.root / "first.tar.gz"
        second = self.root / "second.tar.gz"
        entries = {"bin/browser-worker": (b"binary", 0o755), "viewer/index.html": (b"html", 0o644)}
        release.write_archive(first, entries, 1700000000)
        release.write_archive(second, dict(reversed(list(entries.items()))), 1700000000)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            self.assertEqual(archive.getnames(), sorted(entries))
            for item in archive.getmembers():
                self.assertEqual((item.mtime, item.uid, item.gid), (1700000000, 0, 0))
                self.assertEqual((item.uname, item.gname), ("", ""))

    def test_archive_refuses_secret_runtime_and_traversal_entries(self):
        for name in [".env", "deploy/production.env", "runtime/session.json", "logs/error.log", "../escaped", "sdk/.git/config", "/absolute"]:
            with self.subTest(name=name), self.assertRaises(release.PackageError):
                release.write_archive(self.root / "bad.tar.gz", {name: (b"secret", 0o644)}, 1)
        with self.assertRaises(release.PackageError):
            release.write_archive(self.root / "private.tar.gz", {"chromium/key.txt": (b"-----BEGIN PRIVATE KEY-----", 0o644)}, 1)

    def test_input_symlinks_are_not_followed(self):
        (self.root / "data").write_text("value")
        (self.root / "link").symlink_to(self.root / "data")
        with self.assertRaises(release.PackageError):
            release.read_input(self.root / "link")

    def test_binary_pem_parser_markers_are_not_mistaken_for_embedded_keys(self):
        binary = self.root / "binary"
        binary.write_bytes(b"\x7fELF\x00PEM parser: -----BEGIN PRIVATE KEY-----")
        self.assertEqual(release.read_input(binary), binary.read_bytes())
        release.write_archive(self.root / "binary.tar.gz", {"bin/browser-worker": (binary.read_bytes(), 0o555)}, 1)

    def test_artifact_inventory_verifies_every_declared_digest(self):
        artifact, _, resources = self.chromium_artifact()
        entries, _ = release.chromium_entries(artifact)
        self.assertEqual(entries["chromium/chrome-headless-shell"][0], b"pinned")
        for name, data in resources.items():
            with self.subTest(resource=name):
                (artifact / name).write_bytes(b"modified")
                with self.assertRaises(release.PackageError):
                    release.chromium_entries(artifact)
                (artifact / name).write_bytes(data)

    def test_native_profile_catalog_is_required_for_packaging(self):
        artifact, manifest, _ = self.chromium_artifact()
        manifest["files"] = [item for item in manifest["files"]
                             if item["relative_path"] != "native-process-profiles.json"]
        (artifact / "compatibility.json").write_text(json.dumps(manifest))
        with self.assertRaises(release.PackageError):
            release.chromium_entries(artifact)

    def test_native_catalog_schema_resources_and_binary_mapping_are_bound(self):
        for defect in ("schema", "unlisted-resource", "catalog-digest", "ambiguous-binary"):
            with self.subTest(defect=defect):
                catalog = {"schema_version": 2 if defect == "schema" else 1,
                           "icu_data": "icudtl.dat",
                           "locales": [{"locale": "ko-KR", "pak": "locales/missing.pak"
                                        if defect == "unlisted-resource" else "locales/ko.pak"}],
                           "time_zones": ["Asia/Seoul"]}
                extra = {"duplicate-binary": b"pinned"} if defect == "ambiguous-binary" else None
                artifact, manifest, _ = self.chromium_artifact(catalog=catalog, extra_files=extra)
                if defect == "catalog-digest":
                    manifest["identity"]["launch_profile_digest"] = "b" * 64
                    (artifact / "compatibility.json").write_text(json.dumps(manifest))
                with self.assertRaises(release.PackageError):
                    release.chromium_entries(artifact)

    def test_archive_contains_exact_verified_native_profile_resources(self):
        artifact, _, resources = self.chromium_artifact()
        manifest_bytes = (artifact / "compatibility.json").read_bytes()
        entries, digest = release.chromium_entries(artifact)
        self.assertEqual(digest, hashlib.sha256(manifest_bytes).hexdigest())
        output = self.root / "native-profile.tar.gz"
        release.write_archive(output, entries, 1700000000)
        with tarfile.open(output) as archive:
            self.assertEqual(set(archive.getnames()), {"chromium/compatibility.json",
                                                     *["chromium/" + name for name in resources]})
            for name, data in resources.items():
                self.assertEqual(archive.extractfile("chromium/" + name).read(), data)

    def test_packaging_rejects_manifest_replacement_after_initial_verification(self):
        artifact, manifest, _ = self.chromium_artifact()
        original_read = release.read_input
        changed = json.dumps(dict(manifest, identity=dict(manifest["identity"],
                                                       product_version="HeadlessChrome/replaced"))).encode()

        def replaced_manifest(path):
            return changed if path == artifact / "compatibility.json" else original_read(path)

        with patch.object(release, "read_input", side_effect=replaced_manifest), \
                self.assertRaises(release.PackageError):
            release.chromium_entries(artifact)

    def test_packaging_checks_catalog_bytes_selected_for_archive(self):
        artifact, _, resources = self.chromium_artifact()
        original_read = release.read_input
        changed = resources["native-process-profiles.json"] + b"\n"

        def replaced_catalog(path):
            return changed if path == artifact / "native-process-profiles.json" else original_read(path)

        with patch.object(release, "read_input", side_effect=replaced_catalog), \
                self.assertRaises(release.PackageError):
            release.chromium_entries(artifact)

    def test_archived_native_catalog_is_validated_after_initial_verification(self):
        artifact, _, _ = self.chromium_artifact(catalog={
            "schema_version": 2, "icu_data": "icudtl.dat",
            "locales": [{"locale": "ko-KR", "pak": "locales/ko.pak"}],
            "time_zones": ["Asia/Seoul"]})
        digest = hashlib.sha256((artifact / "compatibility.json").read_bytes()).hexdigest()
        # Isolate packaging's own catalog check: all archived bytes match the
        # manifest, but the catalog must also satisfy the native launch contract.
        with patch.object(release.validation, "verify_artifact", return_value=digest), \
                self.assertRaises(release.PackageError):
            release.chromium_entries(artifact)

    def test_source_policy_rejects_dirty_release_but_labels_dev_explicitly(self):
        with self.assertRaises(release.PackageError):
            release.source_policy({"revision": "a" * 40, "dirty": True}, False)
        self.assertEqual(release.source_policy({"revision": "a" * 40, "dirty": True}, True), "development-unqualified")
        self.assertEqual(release.source_policy({"revision": "a" * 40, "dirty": False}, False), "release-candidate")

    def test_release_binaries_include_runbook_operator_tools(self):
        # README `cargo run` commands act on deployed state, so a release must ship them.
        # `cargo build` lines there only stage kernel-lab inputs.
        readme = (SCRIPT.parents[1] / "README.md").read_text()
        operator = {line.split(" --bin ", 1)[1].split()[0] for line in readme.splitlines()
                    if line.startswith("cargo run ") and " --bin " in line}
        self.assertIn("action_migrate", operator)
        self.assertLessEqual(operator, set(release.BINARIES))
        for name in release.BINARIES:
            with self.subTest(binary=name):
                sources = SCRIPT.parents[1]
                self.assertTrue(any(sources.glob(f"*/*/src/bin/{name}.rs"))
                                or any((manifest.parent / "src/main.rs").is_file()
                                       for manifest in sources.glob(f"*/{name}/Cargo.toml")))
        for name in ("browserd-kernel-probe", "browserd-safety-initialize"):
            self.assertNotIn(name, release.BINARIES)

    def test_qualification_requires_all_current_clean_gates_and_matching_kernel_artifact(self):
        source = {"revision": "a" * 40, "dirty": False}
        reports = [{"tier": tier, "status": "passed", "source_revision": source["revision"], "source_dirty": False,
                    "kernel_release": "kernel-a", "machine": "x86_64", "manifest_sha256": "b" * 64,
                    "probes": list(release.validation.KERNEL_PROBES if tier == "kernel" else release.validation.SOAK_PROBES if tier == "soak" else []),
                    "commands": [{"exit_code": 0, "duration_seconds": 72 * 3600 if tier == "soak" else 1}]} for tier in release.TIERS]
        self.assertFalse(release.qualification(reports, source, "b" * 64, True, "e" * 64)["qualified"])
        smoke = dict(reports[0], tier="kitesurf", probes=list(release.KITESURF_CHECKS),
                     commands=[{"name": release.KITESURF_CASE, "exit_code": 0}], manifest_sha256="e" * 64)
        reports.append(smoke)
        self.assertFalse(release.qualification(reports, source, "b" * 64, True, "f" * 64)["qualified"])
        for invalid in (dict(smoke, probes=["navigate"]), dict(smoke, commands=[]), dict(smoke, machine="other")):
            self.assertFalse(release.qualification(reports[:-1] + [invalid], source, "b" * 64, True, "e" * 64)["qualified"])
        result = release.qualification(reports, source, "b" * 64, True, "e" * 64)
        self.assertTrue(result["qualified"])
        for changed in [reports[:-1], [dict(item, source_dirty=True) for item in reports],
                        [dict(item, source_revision="c" * 40) for item in reports],
                        [dict(item, manifest_sha256="d" * 64) for item in reports],
                        [dict(item, status="blocked") for item in reports]]:
            self.assertFalse(release.qualification(changed, source, "b" * 64, True, "e" * 64)["qualified"])
        changed = [dict(item, kernel_release="kernel-b") if item["tier"] == "soak" else item for item in reports]
        self.assertFalse(release.qualification(changed, source, "b" * 64, True, "e" * 64)["qualified"])
        self.assertFalse(release.qualification(reports, source, "b" * 64, False, "e" * 64)["qualified"])
        missing_probes = [dict(item, probes=[]) if item["tier"] == "kernel" else item for item in reports]
        self.assertFalse(release.qualification(missing_probes, source, "b" * 64, True, "e" * 64)["qualified"])

    def test_kitesurf_runtime_identity_includes_asset_bytes_and_names(self):
        entries = {"host/public/index.html": (b"page", 0o444), "workerd": (b"binary", 0o555)}
        digest = release.kitesurf_digest(entries)
        self.assertEqual(digest, release.kitesurf_digest(dict(reversed(list(entries.items())))))
        for name in list(entries):
            self.assertNotEqual(digest, release.kitesurf_digest(entries | {name: (b"changed", 0o444)}))
        self.assertNotEqual(digest, release.kitesurf_digest(entries | {"extra": (b"page", 0o444)}))

    def test_report_sanitization_does_not_bundle_environment_or_private_logs(self):
        report = {"tier": "fast", "status": "passed", "source_revision": "a" * 40, "source_dirty": False,
                  "environment": {"API_KEY": "secret-value"}, "commands": [{"exit_code": 0, "log": "/private/secret.log"}]}
        sanitized = release.public_gate_report(report)
        self.assertNotIn("secret", json.dumps(sanitized))

    def test_wheel_normalization_rejects_secret_members_and_uses_fixed_metadata(self):
        wheel = self.root / "client.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("browserd/__init__.py", "client")
            archive.writestr("browserd_client-0.1.0.dist-info/METADATA", "metadata")
        one = release.normalized_wheel(wheel, 1700000000)
        two = release.normalized_wheel(wheel, 1700000000)
        self.assertEqual(one, two)
        with zipfile.ZipFile(wheel, "a") as archive:
            archive.writestr("browserd/.env", "TOKEN=secret")
        with self.assertRaises(release.PackageError):
            release.normalized_wheel(wheel, 1700000000)

    def payload_inputs(self):
        repo = self.root / "repo"
        binaries = self.root / "binaries"
        for path in [binaries, repo / "sdk/typescript/dist", repo / "sdk/python/browserd", repo / "viewer-web/src", repo / "deploy"]:
            path.mkdir(parents=True)
        for name in release.BINARIES:
            (binaries / name).write_bytes(b"executable")
            (binaries / name).chmod(0o755)
        for name in ["sdk/typescript/dist/index.js", "sdk/typescript/dist/index.d.ts", "sdk/typescript/README.md", "sdk/python/README.md", "viewer-web/index.html", "viewer-web/styles.css", "viewer-web/src/app.mjs"]:
            (repo / name).write_text("asset")
        shutil.copyfile(SCRIPT.parents[1] / "sdk/typescript/package.json", repo / "sdk/typescript/package.json")
        (repo / "sdk/python/browserd/__init__.py").write_text("client")
        (repo / ".env").write_text("SECRET=must-not-bundle")
        (repo / "deploy/.env.example").write_text("BROWSERD_AUTH_HMAC_SECRET=REPLACE_SECRET\n")
        artifact, _, _ = self.chromium_artifact()
        wheel = self.root / "client.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("browserd/__init__.py", "client")
            archive.writestr("browserd_client-0.1.0.dist-info/METADATA", "Name: browserd-client\nVersion: 0.1.0\n")
            archive.writestr("browserd_client-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
            archive.writestr("browserd_client-0.1.0.dist-info/RECORD", "")
        return repo, binaries, wheel, artifact

    def kitesurf_runtime(self, repo):
        bundle = self.root / "engine"
        pin = json.loads((SCRIPT.parent / "kitesurf/runtime.json").read_text())
        pin["commit"] = "f" * 40
        pin["source_build"]["linux_x86_64_workerd_sha256"] = hashlib.sha256(b"workerd").hexdigest()
        (repo / "scripts/kitesurf").mkdir(parents=True)
        (repo / "scripts/kitesurf/runtime.json").write_text(json.dumps(pin))
        (repo / "services/kitesurf-host").mkdir(parents=True)
        for paths in pin["session_bundle"].values():
            for path in paths:
                shutil.copyfile(SCRIPT.parents[1] / path, repo / path)
        with patch.object(release, "ROOT", repo):
            inputs = release.kitesurf_inputs_digest(pin)
        files = {"workerd": b"workerd", "NOTICE": b"notice", "LICENSE": b"license",
                 "host/modules/session.js": b"worker", "host/modules/render.wasm": b"wasm",
                 "host/public/fonts/example.woff2": b"font",
                 "host/engine-modules.capnp": (
                     f'const revision :Text = "{pin["commit"]}";\n'
                     f'const browserdInputsSha256 :Text = "{inputs}";\n'
                     'const modules :List(Workerd.Worker.Module) = [\n'
                     '(name = "session.js", esModule = embed "modules/session.js"),\n'
                     '(name = "render.wasm", wasm = embed "modules/render.wasm")];\n').encode()}
        for name in ("policy-service.mjs", "runtime.capnp"):
            data = (SCRIPT.parents[1] / "services/kitesurf-host" / name).read_bytes()
            files["host/" + name] = data
        for name, data in files.items():
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return bundle, pin

    def test_kitesurf_bundle_refuses_a_missing_module_and_a_changed_executable(self):
        repo = self.root / "repo"
        bundle, pin = self.kitesurf_runtime(repo)
        with patch.object(release, "ROOT", repo):
            (bundle / "workerd").write_bytes(b"another workerd")
            with self.assertRaisesRegex(release.PackageError, "workerd"):
                release.kitesurf_entries(bundle, pin)
            (bundle / "workerd").write_bytes(b"workerd")
            (bundle / "host/modules/render.wasm").unlink()
            with self.assertRaisesRegex(release.PackageError, "render.wasm"):
                release.kitesurf_entries(bundle, pin)

    def test_prepared_kitesurf_bundle_matches_host_and_patch_inputs(self):
        repo = self.root / "repo"
        bundle, pin = self.kitesurf_runtime(repo)
        (repo / "README.md").write_text("unrelated release note")
        pin["dockerfile"] = "docker/new-name"
        (repo / "scripts/kitesurf/runtime.json").write_text(json.dumps(pin))
        with patch.object(release, "ROOT", repo):
            self.assertIn("kitesurf/host/modules/session.js", release.kitesurf_entries(bundle, pin))
            for name in ("services/kitesurf-host/session-page.mjs", "scripts/kitesurf/session-navigation.patch"):
                with self.subTest(input=name):
                    path = repo / name
                    original = path.read_bytes()
                    path.write_bytes(original + b"\n")
                    with self.assertRaisesRegex(release.PackageError, "rebuild the Kitesurf bundle"):
                        release.kitesurf_entries(bundle, pin)
                    path.write_bytes(original)
            patches = pin["session_bundle"]["patches"]
            with patch.dict(pin["session_bundle"], patches=list(reversed(patches))):
                with self.assertRaisesRegex(release.PackageError, "rebuild the Kitesurf bundle"):
                    release.kitesurf_entries(bundle, pin)
            config = bundle / "host/engine-modules.capnp"
            config.write_text("\n".join(line for line in config.read_text().splitlines() if "browserdInputsSha256" not in line))
            with self.assertRaisesRegex(release.PackageError, "rebuild the Kitesurf bundle"):
                release.kitesurf_entries(bundle, pin)

    def test_payload_staging_includes_only_declared_assets(self):
        repo, binaries, wheel, artifact = self.payload_inputs()
        with patch.object(release, "ROOT", repo):
            entries, _ = release.collect_payload(binaries, wheel, artifact, 1700000000)
        self.assertIn("bin/browser-sandboxd", entries)
        self.assertIn("sdk/python/client.whl", entries)
        self.assertIn("viewer/src/app.mjs", entries)
        source_package = json.loads((repo / "sdk/typescript/package.json").read_bytes())
        self.assertIn("prepack", source_package["scripts"])
        released_package = json.loads(entries["sdk/typescript/package.json"][0])
        self.assertEqual(released_package, {key: value for key, value in source_package.items()
                                            if key not in {"scripts", "devDependencies"}})
        self.assertFalse(any(b"must-not-bundle" in data for data, _mode in entries.values()))
        bundle, pin = self.kitesurf_runtime(repo)
        output = self.root / "development.tar.gz"
        with patch.object(release, "ROOT", repo), \
             patch.object(release.validation, "source_identity", return_value={"source_revision": "a" * 40, "source_dirty": True}), \
             patch.object(release.subprocess, "check_output", return_value="1700000000\n"):
            code = release.main(["--binary-dir", str(binaries), "--python-wheel", str(wheel),
                                 "--chromium-artifact-root", str(artifact), "--kitesurf-runtime", str(bundle),
                                 "--dev-dirty", "--output", str(output)])
        self.assertEqual(code, 0)
        with tarfile.open(output) as archive:
            manifest = json.load(archive.extractfile("manifest.json"))
            self.assertEqual(manifest["kitesurf_revision"], pin["commit"])
            inventory = {entry["path"]: entry["sha256"] for entry in manifest["files"]}
            for path in sorted(bundle.rglob("*")):
                if path.is_file():
                    name = "kitesurf/" + path.relative_to(bundle).as_posix()
                    self.assertEqual(archive.extractfile(name).read(), path.read_bytes())
                    self.assertEqual(archive.getmember(name).mode, 0o555 if name.endswith("/workerd") else 0o444)
                    self.assertEqual(inventory[name], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertFalse(manifest["deployment"]["qualified"])
        self.assertEqual(manifest["candidate"], "development-unqualified")

    def test_build_archives_the_executables_reported_by_cargo(self):
        repo, binaries, wheel, artifact = self.payload_inputs()
        bundle, _ = self.kitesurf_runtime(repo)
        stale = repo / "target/release"
        stale.mkdir(parents=True)
        for name in release.BINARIES:
            (stale / name).write_bytes(b"stale")
            (stale / name).chmod(0o755)

        def build(_tier, commands, _log_root, _env):
            self.assertIn("--message-format=json-render-diagnostics", commands[0].argv)
            wheel_args = commands[-1].argv
            shutil.copy(wheel, Path(wheel_args[wheel_args.index("--wheel-dir") + 1]) / wheel.name)
            log = self.root / "rust-release.log"
            log.write_text("Compiling dependencies\n" + "\n".join(json.dumps({
                "reason": "compiler-artifact", "target": {"name": name, "kind": ["bin"]},
                "executable": str(binaries / name),
            }) for name in release.BINARIES))
            return self.root, {"status": "passed", "commands": [{"name": "rust-release", "log": str(log)}]}

        output = self.root / "release.tar.gz"
        with patch.object(release, "ROOT", repo), \
             patch.object(release.validation, "execute", side_effect=build), \
             patch.object(release.validation, "source_identity", return_value={"source_revision": "a" * 40, "source_dirty": False}), \
             patch.object(release.subprocess, "check_output", return_value="1700000000\n"):
            code = release.main(["--build", "--chromium-artifact-root", str(artifact),
                                 "--kitesurf-runtime", str(bundle), "--output", str(output)])
        self.assertEqual(code, 0)
        with tarfile.open(output) as archive:
            for name in release.BINARIES:
                self.assertEqual(archive.extractfile("bin/" + name).read(), (binaries / name).read_bytes())

    def test_payload_packages_the_current_deploy_tree_for_the_runbook(self):
        repo, binaries, wheel, artifact = self.payload_inputs()
        shutil.rmtree(repo / "deploy")
        shutil.copytree(SCRIPT.parents[1] / "deploy", repo / "deploy",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # Running the deploy and lab tests leaves ignored bytecode caches in a clean checkout.
        for cache in ("deploy/__pycache__/next_epochs.cpython-311.pyc",
                      "deploy/tests/__pycache__/test_wait_ready.cpython-311.pyc"):
            (repo / cache).parent.mkdir(exist_ok=True)
            (repo / cache).write_bytes(b"bytecode")
        with patch.object(release, "ROOT", repo):
            entries, _ = release.collect_payload(binaries, wheel, artifact, 1700000000)
        units = sorted((repo / "deploy/systemd").glob("*.service"))
        self.assertEqual({name for name in entries if name.startswith("deploy/")},
                         {"deploy/" + name for name in release.DEPLOY_RUNTIME}
                         | {"deploy/systemd/" + unit.name for unit in units}
                         | {"deploy/systemd/kitesurf-only/browser-worker.service"})
        runbook = (SCRIPT.parents[1] / "README.md").read_text()
        runbook = runbook.split("## Single-host operating procedure", 1)[1].split("\n## ", 1)[0]
        required = set(re.findall(r"\bdeploy/[\w.-]+(?:/[\w.-]+)*", runbook))
        # Release paths that units, the sandbox launcher and the environment example execute.
        release_path = r"(?:\$\{BROWSERD_RELEASE_ROOT\}|\$BROWSERD_RELEASE_ROOT|/opt/browserd/releases/REPLACE_RELEASE_ID)/((?:bin|deploy)/[\w./-]+)"
        for name, (data, _mode) in entries.items():
            if name.startswith("deploy/"):
                required |= set(re.findall(release_path, data.decode()))
        self.assertLessEqual({"deploy/wait_ready.py", "deploy/run-sandbox.sh", "bin/browser-sandboxd",
                              "bin/browserd-launch-gate"}, required)
        for name in sorted(required):
            with self.subTest(path=name):
                self.assertIn(name, entries)
        self.assertEqual(entries["deploy/run-sandbox.sh"][1], 0o555)
        self.assertEqual(entries["deploy/run-worker.sh"][1], 0o555)
        (repo / "deploy/unclassified.conf").write_text("setting")
        with patch.object(release, "ROOT", repo), self.assertRaises(release.PackageError):
            release.collect_payload(binaries, wheel, artifact, 1700000000)

    def test_worker_units_select_their_backends_with_a_shared_mixed_environment(self):
        deploy = SCRIPT.parents[1] / "deploy"
        (self.root / "deploy").mkdir()
        shutil.copy(deploy / "run-worker.sh", self.root / "deploy")
        (self.root / "bin").mkdir()
        worker = self.root / "bin/browser-worker"
        worker.write_text("#!/bin/sh\nprintf '%s\\n' \"$BROWSERD_WORKER_BACKENDS\"\n")
        worker.chmod(0o755)
        # systemd applies the shared EnvironmentFile after the unit's Environment values.
        env = {"BROWSERD_RELEASE_ROOT": str(self.root), "BROWSERD_WORKER_BACKENDS": "mixed",
               "BROWSERD_KITESURF_CGROUP_ROOT": str(self.root)}
        for unit, expected in [("browser-worker.service", "mixed"),
                               ("kitesurf-only/browser-worker.service", "kitesurf")]:
            with self.subTest(unit=unit):
                lines = (deploy / "systemd" / unit).read_text().splitlines()
                command, = [line.removeprefix("ExecStart=") for line in lines if line.startswith("ExecStart=")]
                argv = [arg.replace("${BROWSERD_RELEASE_ROOT}", str(self.root)) for arg in shlex.split(command)]
                self.assertEqual(subprocess.check_output(argv, env=env, text=True).strip(), expected)

    def test_epoch_helper_reads_both_actual_formats_without_mutating_state(self):
        helper_spec = importlib.util.spec_from_file_location("next_epochs", SCRIPT.parent.parent / "deploy/next_epochs.py")
        helper = importlib.util.module_from_spec(helper_spec)
        helper_spec.loader.exec_module(helper)
        worker = self.root / "worker.epoch"
        daemon = self.root / "daemon.epoch"
        worker.write_text("7\n")
        daemon.write_text("browserd-egressd-daemon-epoch-v1\n11\n")
        self.assertEqual(helper.next_epoch(worker, daemon=False), 8)
        self.assertEqual(helper.next_epoch(daemon, daemon=True), 12)
        self.assertEqual(helper.next_epoch(self.root / "first-boot", daemon=True), 1)
        self.assertEqual(worker.read_text(), "7\n")
        self.assertEqual(daemon.read_text(), "browserd-egressd-daemon-epoch-v1\n11\n")
        daemon.write_text("11\n")
        with self.assertRaises(ValueError):
            helper.next_epoch(daemon, daemon=True)


if __name__ == "__main__":
    unittest.main()
