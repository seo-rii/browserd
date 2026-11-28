#!/usr/bin/env python3
"""Run the same public-CDP experiment against a dedicated local Chromium or Kitesurf."""
import argparse
import asyncio
import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit

from PIL import Image
from playwright.async_api import async_playwright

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


async def exercise(browser, backend, report, origin, requests):
    root = await browser.new_browser_cdp_session()
    version = await root.send("Browser.getVersion")
    report["cdp_version"] = {key: version[key] for key in ("product", "revision", "protocolVersion")}
    require((version["revision"] == "@kitesurf") == (backend == "kitesurf"),
            "CDP revision does not match the requested backend")
    # The plain CDP endpoint provides one default context; Chromium launched through Playwright
    # starts without a context. Use a fresh page in either case on this dedicated test engine.
    context = browser.contexts[0] if browser.contexts else await browser.new_context()
    page = await context.new_page()
    cdp = await context.new_cdp_session(page)
    page.set_default_timeout(5000)

    async def navigate():
        await page.goto(origin + "/start", wait_until="load")
        require(page.url == origin + "/probe", "final URL does not match redirected fixture")
        require("/start" in requests and "/probe" in requests, "fixture did not receive both requests")
        require(await page.title() == "browserd trusted fixture", "fixture title mismatch")
        return {"path": "/probe", "title": await page.title()}

    async def snapshot_node():
        tree = await cdp.send("Accessibility.getFullAXTree")
        matches = [node for node in tree["nodes"]
                   if node.get("role", {}).get("value") == "textbox"
                   and node.get("name", {}).get("value") == "Fixture note"]
        require(len(matches) == 1, "expected exactly one labeled AX textbox")
        backend_id = matches[0]["backendDOMNodeId"]
        node = (await cdp.send("DOM.describeNode", {"backendNodeId": backend_id}))["node"]
        attrs = node["attributes"]
        require(node["localName"] == "input" and dict(zip(attrs[::2], attrs[1::2])).get("id") == "note",
                "AX reference did not resolve to the fixture input")
        return {"backend_node_id": backend_id}

    async def fill():
        backend_id = report["checks"]["snapshot_node"]["observed"]["backend_node_id"]
        await cdp.send("DOM.focus", {"backendNodeId": backend_id})
        await cdp.send("Input.insertText", {"text": "case-one"})
        state = await page.evaluate("""() => [document.querySelector('#note').value,
            document.querySelector('#result').textContent]""")
        require(state == ["case-one", "observed case-one"], "input value or handler observation mismatch")
        return {"value": state[0], "handler_result": state[1]}

    async def capture():
        reply = await cdp.send("Page.captureScreenshot", {
            "format": "png", "clip": {"x": 0, "y": 0, "width": 96, "height": 64, "scale": 1},
        })
        png = base64.b64decode(reply["data"], validate=True)
        with Image.open(BytesIO(png)) as image:
            require(image.format == "PNG" and image.size == (96, 64), "expected 96x64 PNG")
            rgb = image.convert("RGB")
            require(rgb.getpixel((24, 32)) == (23, 73, 143)
                    and rgb.getpixel((72, 32)) == (241, 185, 53), "fixture pixel mismatch")
        return {"width": 96, "height": 64, "sha256": hashlib.sha256(png).hexdigest()}

    async def reload():
        before = requests.count("/probe")
        await page.reload(wait_until="load")
        require(requests.count("/probe") > before, "server did not observe reload")
        require(await page.locator("#result").text_content() == "untouched", "document did not reset")
        return {"handler_result": "untouched"}

    async def close_page():
        await page.close()
        require(page.is_closed(), "page close event missing")
        return {"page_closed": True}

    async def check(name, operation, requires=()):
        if any(report["checks"][dep]["status"] != "passed" for dep in requires):
            return
        try:
            observed = await asyncio.wait_for(operation(), timeout=10)
            report["checks"][name] = {"status": "passed", "observed": observed}
        except Exception as exc:
            report["checks"][name] = {"status": "failed", "error": str(exc)[:500] or type(exc).__name__}

    await check("navigate", navigate)
    await check("snapshot_node", snapshot_node, ("navigate",))
    await check("fill", fill, ("snapshot_node",))
    await check("capture", capture, ("navigate",))
    await check("reload", reload, ("navigate",))
    await check("close_page", close_page)


async def run(args):
    report = {
        "backend": args.backend,
        "fixture_sha256": hashlib.sha256(FIXTURE).hexdigest(),
        "checks": {name: {"status": "unverified"} for name in CHECKS},
    }
    if args.backend == "kitesurf":
        report["expected_source_commit"] = PIN["commit"]
        report["operator_image_revision"] = args.image_revision
        report["operator_image_digest"] = args.image_digest
    try:
        async with async_playwright() as pw:
            if args.endpoint:
                browser = await pw.chromium.connect_over_cdp(args.endpoint, timeout=5000)
            else:
                browser = await pw.chromium.launch(executable_path=args.chromium_executable, chromium_sandbox=True)
            try:
                with serve_fixture() as (origin, requests):
                    await asyncio.wait_for(exercise(browser, args.backend, report, origin, requests), timeout=85)
            finally:
                await asyncio.wait_for(browser.close(), timeout=5)
    except Exception as exc:
        report["error"] = str(exc)[:500] or type(exc).__name__
    print(json.dumps(report, indent=2, sort_keys=True))
    return int("error" in report or any(c["status"] != "passed" for c in report["checks"].values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", required=True, choices=("chromium", "kitesurf"))
    parser.add_argument("--endpoint", help="loopback ws:// browser CDP URL in the fixture network namespace")
    parser.add_argument("--chromium-executable", help="Chromium binary to launch locally")
    parser.add_argument("--image-revision", help="Kitesurf commit from locally verified image provenance")
    parser.add_argument("--image-digest", help="Kitesurf OCI image digest observed by operator")
    args = parser.parse_args()
    if args.backend == "kitesurf" and not args.endpoint:
        parser.error("Kitesurf requires a dedicated local CDP endpoint")
    if args.endpoint and args.chromium_executable:
        parser.error("--endpoint and --chromium-executable are mutually exclusive")
    if args.backend == "chromium" and (args.image_revision or args.image_digest):
        parser.error("image provenance applies only to Kitesurf")
    if args.image_revision and not re.fullmatch(r"[0-9a-f]{40}", args.image_revision):
        parser.error("expected a full git revision")
    if args.image_digest and not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image_digest):
        parser.error("expected an OCI sha256 digest")
    if args.endpoint:
        endpoint = urlsplit(args.endpoint)
        if (endpoint.scheme != "ws" or endpoint.hostname not in ("127.0.0.1", "::1")
                or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment):
            parser.error("expected a dedicated loopback WebSocket endpoint without credentials")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
