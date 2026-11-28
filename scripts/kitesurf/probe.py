#!/usr/bin/env python3
"""Run the same public-CDP experiment against a dedicated local Chromium or Kitesurf."""
import argparse
import base64
from contextlib import closing, contextmanager, nullcontext
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from PIL import Image
from websocket import create_connection

HERE = Path(__file__).resolve().parent
PIN = json.loads((HERE / "runtime.json").read_text())
FIXTURE = (HERE / "fixture.html").read_bytes()
CHECKS = ("navigate", "snapshot_node", "fill", "capture", "reload", "close_page")


def require(condition, message):
    if not condition:
        raise ValueError(message)


@contextmanager
def serve_fixture():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/probe")
            elif self.path == "/probe":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(FIXTURE)))
            else:
                self.send_error(404)
                return
            self.end_headers()
            if self.path == "/probe":
                self.wfile.write(FIXTURE)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def launch_chromium(executable):
    executable = executable or os.getenv("BROWSERD_TEST_CHROMIUM") or shutil.which("chromium")
    require(executable, "set --chromium-executable or BROWSERD_TEST_CHROMIUM")
    with tempfile.TemporaryDirectory(prefix="browserd-probe-") as profile:
        process = subprocess.Popen([
            executable, "--headless", "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0", f"--user-data-dir={profile}", "--no-first-run",
            "--disable-background-networking", "--disable-component-update", "about:blank",
        ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            def read_endpoint():
                require(process.poll() is None, "Chromium exited before opening CDP")
                port_file = Path(profile) / "DevToolsActivePort"
                if port_file.exists():
                    lines = port_file.read_text().splitlines()
                    if len(lines) == 2:
                        return f"ws://127.0.0.1:{int(lines[0])}{lines[1]}"
            yield wait_until(read_endpoint, "Chromium did not open CDP")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def wait_until(predicate, message):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise ValueError(message)


class CDP:
    """One outstanding command on one fixture connection; no discovery or auto-attach."""
    def __init__(self, socket):
        self.socket = socket
        self.seq = 0

    def send(self, method, params=None, session=None):
        self.seq += 1
        request = {"id": self.seq, "method": method, "params": params or {}}
        if session is not None:
            request["sessionId"] = session
        self.socket.send(json.dumps(request))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            self.socket.settimeout(max(0.01, deadline - time.monotonic()))
            reply = json.loads(self.socket.recv())
            if reply.get("id") != self.seq:
                continue
            if "error" in reply:
                raise ValueError(f"{method}: {reply['error']}")
            return reply["result"]
        raise TimeoutError(method)


def exercise(cdp, backend, report, origin, requests):
    version = cdp.send("Browser.getVersion")
    report["cdp_version"] = {key: version[key] for key in ("product", "revision", "protocolVersion")}
    require((version["revision"] == "@kitesurf") == (backend == "kitesurf"),
            "CDP revision does not match the requested backend")
    target = cdp.send("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]

    def send(method, params=None):
        return cdp.send(method, params, session)

    def evaluate(expression):
        reply = send("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        require("exceptionDetails" not in reply, "fixture evaluation threw")
        return reply["result"].get("value")

    def navigate():
        reply = send("Page.navigate", {"url": origin + "/start"})
        require(not reply.get("errorText"), f"fixture navigation failed: {reply.get('errorText')}")
        wait_until(lambda: evaluate("document.title === 'browserd trusted fixture' && "
                                    "document.readyState === 'complete'"),
                   "fixture document did not finish loading")
        require(evaluate("location.href") == origin + "/probe", "final URL does not match redirected fixture")
        require("/start" in requests and "/probe" in requests, "fixture did not receive both requests")
        return {"path": "/probe", "title": "browserd trusted fixture"}

    def snapshot_node():
        tree = send("Accessibility.getFullAXTree")
        matches = [node for node in tree["nodes"]
                   if node.get("role", {}).get("value") == "textbox"
                   and node.get("name", {}).get("value") == "Fixture note"]
        require(len(matches) == 1, "expected exactly one labeled AX textbox")
        backend_id = matches[0]["backendDOMNodeId"]
        node = send("DOM.describeNode", {"backendNodeId": backend_id})["node"]
        attrs = node["attributes"]
        require(node["localName"] == "input" and dict(zip(attrs[::2], attrs[1::2])).get("id") == "note",
                "AX reference did not resolve to the fixture input")
        return {"backend_node_id": backend_id}

    def fill():
        backend_id = report["checks"]["snapshot_node"]["observed"]["backend_node_id"]
        send("DOM.focus", {"backendNodeId": backend_id})
        send("Input.insertText", {"text": "case-one"})
        state = evaluate("[document.querySelector('#note').value, document.querySelector('#result').textContent]")
        require(state == ["case-one", "observed case-one"], "input value or handler observation mismatch")
        return {"value": state[0], "handler_result": state[1]}

    def capture():
        reply = send("Page.captureScreenshot", {
            "format": "png", "clip": {"x": 0, "y": 0, "width": 96, "height": 64, "scale": 1},
        })
        png = base64.b64decode(reply["data"], validate=True)
        with Image.open(BytesIO(png)) as image:
            require(image.format == "PNG" and image.size == (96, 64), "expected 96x64 PNG")
            rgb = image.convert("RGB")
            require(rgb.getpixel((24, 32)) == (23, 73, 143)
                    and rgb.getpixel((72, 32)) == (241, 185, 53), "fixture pixel mismatch")
        return {"width": 96, "height": 64, "sha256": hashlib.sha256(png).hexdigest()}

    def reload():
        marker = evaluate("document.querySelector('#result').textContent = 'before reload'")
        require(marker == "before reload", "could not mark the document before reload")
        before = requests.count("/probe")
        send("Page.reload", {"ignoreCache": True})
        wait_until(lambda: requests.count("/probe") > before and
                   evaluate("document.querySelector('#result')?.textContent") == "untouched",
                   "reload did not fetch and reset the fixture")
        return {"handler_result": "untouched"}

    def close_page():
        reply = cdp.send("Target.closeTarget", {"targetId": target})
        require(reply.get("success"), "close target did not acknowledge")
        wait_until(lambda: all(info["targetId"] != target for info in cdp.send("Target.getTargets")["targetInfos"]),
                   "closed target still listed")
        return {"page_closed": True}

    def check(name, operation, requires=()):
        if any(report["checks"][dep]["status"] != "passed" for dep in requires):
            return
        try:
            observed = operation()
            report["checks"][name] = {"status": "passed", "observed": observed}
        except Exception as exc:
            report["checks"][name] = {"status": "failed", "error": str(exc)[:500] or type(exc).__name__}

    check("navigate", navigate)
    check("snapshot_node", snapshot_node, ("navigate",))
    check("fill", fill, ("snapshot_node",))
    check("capture", capture, ("navigate",))
    check("reload", reload, ("navigate",))
    check("close_page", close_page)


def run(args):
    report = {
        "backend": args.backend,
        "fixture_sha256": hashlib.sha256(FIXTURE).hexdigest(),
        "checks": {name: {"status": "unverified"} for name in CHECKS},
    }
    if args.backend == "kitesurf":
        report["expected_source_commit"] = PIN["commit"]
        if args.source_revision:
            report["operator_source_revision"] = args.source_revision
        else:
            report["operator_image_revision"] = args.image_revision
            report["operator_image_digest"] = args.image_digest
    try:
        connection = nullcontext(args.endpoint) if args.endpoint else launch_chromium(args.chromium_executable)
        with connection as endpoint, serve_fixture() as (origin, requests):
            with closing(create_connection(endpoint, suppress_origin=True, timeout=5,
                                           http_no_proxy=["127.0.0.1", "::1"])) as socket:
                exercise(CDP(socket), args.backend, report, origin, requests)
    except Exception as exc:
        report["error"] = str(exc)[:500] or type(exc).__name__
    print(json.dumps(report, indent=2, sort_keys=True))
    return int("error" in report or any(c["status"] != "passed" for c in report["checks"].values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", required=True, choices=("chromium", "kitesurf"))
    parser.add_argument("--endpoint", help="loopback ws:// browser CDP URL in the fixture network namespace")
    parser.add_argument("--chromium-executable", help="Chromium binary to launch locally")
    revision = parser.add_mutually_exclusive_group()
    revision.add_argument("--image-revision", help="Kitesurf commit from locally verified image provenance")
    revision.add_argument("--source-revision", help="checked-out Kitesurf commit used for a source build")
    parser.add_argument("--image-digest", help="Kitesurf OCI image digest observed by operator")
    args = parser.parse_args()
    if args.backend == "kitesurf" and not args.endpoint:
        parser.error("Kitesurf requires a dedicated local CDP endpoint")
    if args.endpoint and args.chromium_executable:
        parser.error("--endpoint and --chromium-executable are mutually exclusive")
    if args.backend == "chromium" and (args.image_revision or args.image_digest or args.source_revision):
        parser.error("engine provenance applies only to Kitesurf")
    if args.source_revision and args.image_digest:
        parser.error("an OCI digest requires an image build")
    commit = args.source_revision or args.image_revision
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        parser.error("expected a full git revision")
    if args.image_digest and not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image_digest):
        parser.error("expected an OCI sha256 digest")
    if args.endpoint:
        endpoint = urlsplit(args.endpoint)
        if (endpoint.scheme != "ws" or endpoint.hostname not in ("127.0.0.1", "::1")
                or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment):
            parser.error("expected a dedicated loopback WebSocket endpoint without credentials")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
