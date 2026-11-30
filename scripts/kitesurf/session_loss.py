#!/usr/bin/env python3
"""Check fresh page state after a public-CDP disconnect/reconnect on a dedicated local Kitesurf."""
import argparse
import hashlib
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from urllib.parse import urlsplit

from websocket import create_connection

from probe import CDP, FIXTURE, PIN, require, wait_until


@contextmanager
def serve_loss_fixture():
    receipts = []
    received = threading.Event()

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/document":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(FIXTURE)))
            self.end_headers()
            self.wfile.write(FIXTURE)

        def do_POST(self):
            if self.path != "/effect":
                self.send_error(404)
                return
            receipts.append(self.path)
            received.set()
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/document", receipts, received
        finally:
            server.shutdown()
            thread.join()


def connect(endpoint):
    return create_connection(endpoint, timeout=5, suppress_origin=True, http_no_proxy=["127.0.0.1", "::1"])


def evaluate(cdp, session, expression):
    result = cdp.send("Runtime.evaluate", {"expression": expression, "returnByValue": True}, session)
    require("exceptionDetails" not in result, "fixture evaluation failed")
    return result["result"].get("value")


def open_page(cdp, url):
    target = cdp.send("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    cdp.send("Page.navigate", {"url": url}, session)
    wait_until(lambda: evaluate(cdp, session, "document.querySelector('#result')?.textContent") == "untouched",
               "fixture document did not load")
    return target, session


def measure(endpoint, report):
    marker = "old-connection-only"
    with serve_loss_fixture() as (url, receipts, received):
        with closing(connect(endpoint)) as first:
            old_cdp = CDP(first)
            version = old_cdp.send("Browser.getVersion")
            require(version.get("revision") == "@kitesurf", "requires a dedicated Kitesurf engine")
            report["cdp_version"] = {key: version[key] for key in ("revision", "product", "protocolVersion")}
            old_connection = first.getheaders().get("x-kitesurf-session-id")
            require(old_connection, "upgrade lacked a Kitesurf connection ID")
            old_target, old_session = open_page(old_cdp, url)
            evaluate(old_cdp, old_session, f"document.querySelector('#note').value = '{marker}'")
            require(evaluate(old_cdp, old_session, "document.querySelector('#note').value") == marker,
                    "marker absent before disconnect")

            # Observe delivery separately at the destination before this client disconnects.
            old_cdp.send("Runtime.evaluate", {
                "expression": "fetch('/effect', {method:'POST'}).then(r => r.status)",
                "awaitPromise": True, "returnByValue": True,
            }, old_session)
            report["effect_commands_sent"] = 1
            require(received.wait(10), "fixture did not receive the single submitted effect")
            report["fixture_receipts_before_disconnect"] = len(receipts)

        with closing(connect(endpoint)) as second:
            cdp = CDP(second)
            connection = second.getheaders().get("x-kitesurf-session-id")
            report["distinct_connection"] = bool(connection and connection != old_connection)
            targets = cdp.send("Target.getTargets")["targetInfos"]
            report["old_target_absent"] = all(t["targetId"] != old_target for t in targets)
            target, session = open_page(cdp, url)
            try:
                report["distinct_page_session"] = old_session != session
                report["distinct_target"] = old_target != target
                report["new_input_empty"] = evaluate(cdp, session, "document.querySelector('#note').value") == ""
                # Observe a bounded interval; this does not establish worker/isolate reclamation.
                time.sleep(0.5)
                report["fixture_receipts_after_reconnect"] = len(receipts)
                report["post_reconnect_observation_ms"] = 500
            finally:
                require(cdp.send("Target.closeTarget", {"targetId": target}).get("success"),
                        "new target did not acknowledge close")

    checks = {
        "fresh_scope": all(report[key] for key in (
            "distinct_connection", "distinct_page_session", "distinct_target", "new_input_empty", "old_target_absent",
        )),
        "single_observed_effect": report["fixture_receipts_before_disconnect"] == report["fixture_receipts_after_reconnect"] == 1,
    }
    report["checks"] = {key: "passed" if passed else "failed" for key, passed in checks.items()}
    report["status"] = "passed" if all(checks.values()) else "failed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="dedicated loopback WebSocket browser endpoint")
    parser.add_argument("--source-revision", required=True, choices=[PIN["commit"]],
                        help="operator-verified Kitesurf build revision")
    args = parser.parse_args()
    url = urlsplit(args.endpoint)
    if (url.scheme != "ws" or url.hostname not in ("127.0.0.1", "::1") or url.path != "/devtools/browser"
            or url.username or url.password or url.query or url.fragment):
        parser.error("expected loopback ws:// browser endpoint without credentials or query")
    report = {
        "operator_source_revision": args.source_revision,
        "fixture_sha256": hashlib.sha256(FIXTURE).hexdigest(),
        "raw_cdp_stale_handle_rejection": "not_established",
        "status": "unverified",
    }
    try:
        measure(args.endpoint, report)
    except Exception as exc:
        report["error"] = str(exc)[:400] or type(exc).__name__
    print(json.dumps(report, sort_keys=True, indent=2))
    return int(report["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
