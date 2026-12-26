import json
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

from browserd import (
    ArtifactListPage,
    BrowserdClient,
    BrowserdError,
    DispatchUncertainError,
    EventGapError,
    Response,
    TransportError,
)


class ScriptedTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body, timeout))
        next_value = self.responses.pop(0)
        if isinstance(next_value, Exception):
            raise next_value
        return next_value


def response(status, body, headers=None):
    return Response(status=status, headers=headers or {}, body=json.dumps(body).encode())


FIXTURE = json.loads((Path(__file__).resolve().parents[2] / "fixtures/http_contract.json").read_text())


def wire(name, changes=None, trace_id=None):
    value = deepcopy(FIXTURE["responses"][name])
    wrapper = next((key for key in ("operation", "session", "page", "ownership", "artifact", "approval") if key in value["data"]), None)
    target = value["data"][wrapper] if wrapper else value["data"]
    target.update(changes or {})
    value["trace_id"] = trace_id or FIXTURE["ids"]["trace"]
    return value


class ClientTests(unittest.TestCase):
    def test_action_request_requires_context_and_accepts_documented_payload_fields(self):
        from browserd import Action, ActionRequest

        self.assertEqual(ActionRequest.__required_keys__, {
            "page_id", "if_session_incarnation", "execution_timeout_ms", "action",
        })
        self.assertEqual(Action.__required_keys__, {"type"})
        self.assertTrue({"node_ref", "artifact_ids", "secret_ref", "origins"} <= Action.__optional_keys__)

    def test_action_response_retains_optional_json_results_and_failure_reasons(self):
        from browserd import ActionResponse, JsonValue

        self.assertEqual(ActionResponse.__required_keys__, {"action_id", "status", "session_sequence"})
        self.assertTrue({"result", "reason", "retryable", "resolution"} <= ActionResponse.__optional_keys__)
        results: list[JsonValue] = [{"url": "https://example.test/here"}, [1, "x"], False, 0, None]
        transport = ScriptedTransport([
            response(200, wire("action_queued", {"status": "succeeded", "result": result}))
            for result in results
        ] + [
            response(200, wire("action_queued", {"status": "succeeded"})),
            response(200, wire("action_queued", {"status": "failed_known"})),
            response(200, wire("action_queued", {"status": "failed_known", "reason": "not_dispatched"})),
            response(200, wire("action_unknown")),
        ])
        client = BrowserdClient("https://api.example", transport=transport)
        for result in results:
            action = client.wait_for_action("s", "a", max_polls=1)
            self.assertEqual(action["result"], result)
        self.assertNotIn("result", client.get_action("s", "a"))
        self.assertNotIn("reason", client.get_action("s", "a"))
        self.assertEqual(client.get_action("s", "a")["reason"], "not_dispatched")
        self.assertEqual(client.get_action("s", "a")["reason"], "ambiguous_transport_loss")

    def test_malformed_action_details_stop_polling_and_preserve_dispatch_identity(self):
        for fields in [
            {"status": "queued", "result": None},
            {"status": "failed_known", "reason": 1},
            {"status": "outcome_unknown", "retryable": False, "reason": ""},
            {"status": "succeeded", "reason": "not_dispatched"},
            {"status": "succeeded", "retryable": True},
        ]:
            with self.subTest(fields=fields):
                invalid = response(200, wire("action_queued", fields))
                transport = ScriptedTransport([invalid, invalid])
                client = BrowserdClient("https://api.example", transport=transport, sleep=lambda _: None)
                with self.assertRaises(TransportError):
                    client.wait_for_action("s", "a", max_polls=2)
                with self.assertRaises(DispatchUncertainError) as error:
                    client.create_action("s", {
                        "page_id": "p", "if_session_incarnation": 1, "execution_timeout_ms": 1000,
                        "action": {"type": "get_url"},
                    }, idempotency_key="original")
                self.assertEqual(error.exception.idempotency_key, "original")
                self.assertEqual(len(transport.calls), 2)

    def test_polling_distinguishes_action_outcome_from_reconciliation(self):
        transport = ScriptedTransport([
            response(200, wire("session", {"reconciliation_action_id": "action-1"})),
            response(200, wire("action_unknown", {"resolution": "confirmed_executed", "resolved_at_millis": 1234})),
            response(200, wire("action_unknown", {"resolution": "confirmed_executed"})),
        ])
        client = BrowserdClient("https://api.example", transport=transport)
        self.assertEqual(client.get_session("s")["reconciliation_action_id"], "action-1")
        result = client.get_action("s", "action-1")
        self.assertEqual(result["status"], "outcome_unknown")
        self.assertEqual(result["resolution"], "confirmed_executed")
        self.assertEqual(result["resolved_at_millis"], 1234)
        with self.assertRaises(TransportError):
            client.get_action("s", "action-1")

    def test_ambiguous_acceptance_recovers_original_key_without_retry(self):
        transport = ScriptedTransport([response(503, {"error": {
            "code": "worker_unavailable", "message": "request failed", "retryable": False,
            "details": {"reason": "action_acceptance_unknown"}, "trace_id": "trace",
        }})])
        client = BrowserdClient("https://api.example", transport=transport)
        with self.assertRaises(DispatchUncertainError) as caught:
            client.create_action("ses", {
                "page_id": "page-1", "if_session_incarnation": 1, "execution_timeout_ms": 1000,
                "action": {"type": "click", "node_ref": "node"},
            }, wait_ms=0)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(caught.exception.idempotency_key, transport.calls[0][2]["Idempotency-Key"])

    def test_webhook_management_preserves_revision_and_uses_idempotent_writes(self):
        import uuid

        data = {
            "id": "test", "url": "https://example.test/", "revision": 1, "status": "active",
            "failure_count": 0, "cursor": 0, "suspension_reason": None, "gap_observation": None,
            "signing_key_id": "key", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }
        envelope = {"data": data, "trace_id": "test"}
        registered = {**envelope, "data": {**data, "signing_secret": "test-only"}}
        transport = ScriptedTransport([response(200, wire) for wire in (
            envelope, registered, envelope, envelope, registered, envelope,
        )])
        client = BrowserdClient("https://api.example", transport=transport)
        self.assertEqual(client.get_webhook_endpoint()["revision"], 1)
        self.assertIn("signing_secret", client.put_webhook_endpoint({"url": data["url"]}))
        resume = {"expected_revision": 1, "mode": {"type": "continue"}}
        client.resume_webhook_endpoint(resume)
        client.delete_webhook_endpoint({"expected_revision": 2})
        self.assertEqual([call[0] for call in transport.calls], ["GET", "PUT", "POST", "DELETE"])
        self.assertTrue(transport.calls[2][1].endswith("/v1/webhook-endpoint/resume"))
        self.assertEqual(json.loads(transport.calls[2][3]), resume)
        self.assertEqual(json.loads(transport.calls[3][3]), {"expected_revision": 2})
        keys = {uuid.UUID(call[2]["Idempotency-Key"]) for call in transport.calls[1:]}
        self.assertEqual(len(keys), 3)
        with self.assertRaises(TransportError):
            client.get_webhook_endpoint()
        with self.assertRaises(DispatchUncertainError):
            client.put_webhook_endpoint({"url": data["url"]})

    def test_default_transport_exposes_scoped_cookie_to_websocket_client(self):
        from urllib.request import Request

        class Gateway(BaseHTTPRequestHandler):
            def do_POST(peer):
                # Closing with unread POST bytes can reset the connection on Windows.
                peer.rfile.read(int(peer.headers.get("Content-Length", 0)))
                peer.send_response(200)
                peer.send_header("Set-Cookie", (
                    "browserd_viewer_ticket=test-only; Path=/v1/sessions/s/viewer; "
                    "Secure; HttpOnly; SameSite=Strict"
                ))
                peer.end_headers()
                peer.wfile.write(json.dumps(wire("viewer_ticket")).encode())

            def log_message(peer, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Gateway) as server:
            thread = Thread(target=server.handle_request)
            thread.start()
            client = BrowserdClient(f"http://127.0.0.1:{server.server_port}")
            try:
                issued = client.create_viewer_ticket("s", {"session_incarnation": 1, "scopes": {"read": True, "control": False, "admin": False}, "ttl_seconds": 60})
            finally:
                thread.join()
        self.assertNotIn("test-only", str(issued))
        url = client.viewer_websocket_url("s")
        for candidate in (url, url.replace("/s/", "/other/"), url.replace("127.0.0.1", "localhost")):
            request = Request(candidate)
            client.viewer_cookie_jar.add_cookie_header(request)
            self.assertFalse(request.has_header("Cookie"))
        secure = Request(url.replace("ws:", "wss:"))
        client.viewer_cookie_jar.add_cookie_header(secure)
        self.assertEqual(secure.get_header("Cookie"), "browserd_viewer_ticket=test-only")

    def test_default_transport_stops_at_mutation_redirects(self):
        calls = []

        class RedirectingGateway(BaseHTTPRequestHandler):
            def do_POST(peer):
                calls.append((peer.command, peer.path))
                peer.rfile.read(int(peer.headers.get("Content-Length", 0)))
                if peer.path.endswith("/uploads"):
                    peer.send_response(status)
                    peer.send_header("Location", "/complete")
                    peer.end_headers()
                else:
                    peer.send_response(200)
                    peer.end_headers()
                    peer.wfile.write(json.dumps(wire("artifact")).encode())

            do_GET = do_POST

            def log_message(peer, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), RedirectingGateway) as server:
            thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01))
            thread.start()
            try:
                client = BrowserdClient(f"http://127.0.0.1:{server.server_port}")
                for status in (301, 302, 303, 307, 308):
                    with self.subTest(status=status):
                        calls.clear()
                        with self.assertRaises(DispatchUncertainError) as error:
                            client.create_artifact_upload("s", {"display_filename": "fixture"}, request_id="request")
                        self.assertEqual(error.exception.request_id, "request")
                        self.assertEqual(calls, [("POST", "/v1/sessions/s/artifacts/uploads")])
            finally:
                server.shutdown()
                thread.join()

    def test_artifact_content_consumes_the_token_once_and_returns_bytes(self):
        token = "a" * 64
        binary = b"\x00\xff<binary>"
        for data in (binary, b""):
            transport = ScriptedTransport([Response(200, {
                "Content-Type": "application/octet-stream", "Content-Length": str(len(data)),
            }, data)])
            client = BrowserdClient("https://api.example/prefix", token="capability", transport=transport)
            self.assertEqual(client.get_artifact_content("s/a", "f/a", token, request_id="request"), data)
            method, url, headers, body, _ = transport.calls[0]
            self.assertEqual((method, url, body), ("GET", "https://api.example/prefix/v1/sessions/s%2Fa/artifacts/f%2Fa/content", None))
            self.assertEqual(headers["Authorization"], "Bearer capability")
            self.assertEqual(headers["X-Browserd-Download-Token"], token)
            self.assertEqual(headers["X-Request-Id"], "request")

        for reply, failure in [
            (Response(200, {"Content-Type": "application/octet-stream", "Content-Length": "10"}, b"abc"), TransportError),
            (response(200, wire("artifact")), TransportError),
            (OSError("connection lost"), TransportError),
            (response(503, {"error": {"code": "overloaded", "message": "busy", "retryable": True}}), BrowserdError),
        ]:
            transport = ScriptedTransport([reply])
            client = BrowserdClient("https://api.example", transport=transport)
            with self.assertRaises(failure):
                client.get_artifact_content("s", "f", token)
            self.assertEqual(len(transport.calls), 1)

    def test_query_all_preserves_frame_paths_without_adding_legacy_fields(self):
        transport = ScriptedTransport([
            response(200, wire("action_queued", {"action_id": "act-query", "status": "succeeded"}))
            for _ in range(3)
        ])
        client = BrowserdClient("https://api.example", transport=transport)
        for action in [
            {"type": "query_all", "selector": "input"},
            {"type": "query_all", "selector": "input", "frame_path": []},
            {"type": "query_all", "selector": "input", "frame_path": ["iframe#outer", "iframe#inner"]},
        ]:
            body = {
                "page_id": "page-1", "if_session_incarnation": 1,
                "execution_timeout_ms": 30_000, "action": action,
            }
            client.create_action("session-1", body)
            self.assertEqual(json.loads(transport.calls[-1][3]), body)
        self.assertNotIn("frame_path", json.loads(transport.calls[0][3])["action"])

    def test_public_routes_headers_and_escaping(self):
        responses = [response(200, wire(name)) for name in ["operation_queued", "operation_queued", "operation_queued", "sessions", "session", "session", "ownership", "ownership", "pages", "page", "page_deleted", "page", "action_queued", "action_queued", "action_queued", "action_queued", "event_page", "viewer_ticket", "artifact", "artifact", "artifact_download", "approvals", "approval", "approval"]]
        transport = ScriptedTransport(responses)
        client = BrowserdClient("https://api.example/", token="secret", transport=transport)
        client.create_session({"backend": "chromium", "requires_file_transfer": False}, idempotency_key="idem-session")
        self.assertEqual(json.loads(transport.calls[-1][3]), {"backend": "chromium"})
        client.get_operation("op/a")
        client.cancel_operation("op/a")
        client.list_sessions(lifecycle="ready", limit=50, page_token="next token")
        client.get_session("ses/a")
        client.close_session("ses/a")
        client.reconnect_session(
            "ses/a", {"token": "reconnect-token", "binding": "client-1"}
        )
        client.transfer_session(
            "ses/a", {"new_worker_id": "worker-1", "new_worker_epoch": 2}
        )
        client.list_pages("ses/a")
        client.create_page("ses/a", {"url": "about:blank"})
        client.close_page("ses/a", "pg/a")
        client.activate_page("ses/a", "pg/a")
        client.create_action(
            "ses/a",
            {"action": {"type": "navigate"}},
            idempotency_key="idem-action", wait_ms=500,
        )
        client.get_action("ses/a", "act/a")
        client.cancel_action("ses/a", "act/a")
        client.resolve_action(
            "ses/a",
            "act/a",
            {"resolution": "abandoned", "basis": "caller_choice"},
        )
        client.list_events(cursor="cur/a", limit=25)
        client.create_viewer_ticket("ses/a", {"session_incarnation": 1, "scopes": {"read": True, "control": False, "admin": False}, "ttl_seconds": 60})
        client.create_artifact_upload("ses/a", {"filename": "file.txt"})
        client.get_artifact("ses/a", "art/a")
        client.create_artifact_download_token("ses/a", "art/a")
        client.list_approvals(
            state="pending",
            session_id="ses/a",
            limit=20,
            page_token="next page",
        )
        client.get_approval("apr/a")
        client.decide_approval("apr/a", {"decision": "approve"})
        paths = [
            (method, __import__("urllib.parse").parse.urlsplit(url).path)
            for method, url, *_ in transport.calls
        ]
        self.assertEqual(
            paths,
            [
                ("POST", "/v1/sessions"),
                ("GET", "/v1/operations/op%2Fa"),
                ("DELETE", "/v1/operations/op%2Fa"),
                ("GET", "/v1/sessions"),
                ("GET", "/v1/sessions/ses%2Fa"),
                ("DELETE", "/v1/sessions/ses%2Fa"),
                ("POST", "/v1/sessions/ses%2Fa/reconnect"),
                ("POST", "/v1/sessions/ses%2Fa/transfer"),
                ("GET", "/v1/sessions/ses%2Fa/pages"),
                ("POST", "/v1/sessions/ses%2Fa/pages"),
                ("DELETE", "/v1/sessions/ses%2Fa/pages/pg%2Fa"),
                ("POST", "/v1/sessions/ses%2Fa/pages/pg%2Fa/activate"),
                ("POST", "/v1/sessions/ses%2Fa/actions"),
                ("GET", "/v1/sessions/ses%2Fa/actions/act%2Fa"),
                ("DELETE", "/v1/sessions/ses%2Fa/actions/act%2Fa"),
                ("POST", "/v1/sessions/ses%2Fa/actions/act%2Fa/resolve"),
                ("GET", "/v1/events"),
                ("POST", "/v1/sessions/ses%2Fa/viewer-ticket"),
                ("POST", "/v1/sessions/ses%2Fa/artifacts/uploads"),
                ("GET", "/v1/sessions/ses%2Fa/artifacts/art%2Fa"),
                ("POST", "/v1/sessions/ses%2Fa/artifacts/art%2Fa/download"),
                ("GET", "/v1/approvals"),
                ("GET", "/v1/approvals/apr%2Fa"),
                ("POST", "/v1/approvals/apr%2Fa/decision"),
            ],
        )
        headers = transport.calls[0][2]
        self.assertEqual(headers["Authorization"], "Bearer secret")
        self.assertEqual(headers["Idempotency-Key"], "idem-session")
        self.assertNotIn("Prefer", headers)
        self.assertEqual(transport.calls[12][2]["Prefer"], "wait=500")
        for wait_ms in (0, 500):
            with self.assertRaises(TypeError):
                client.create_session({}, wait_ms=wait_ms)
        self.assertTrue(headers["X-Request-Id"])
        approval_query = __import__("urllib.parse").parse.urlsplit(
            transport.calls[21][1]
        ).query
        approval_parameters = __import__("urllib.parse").parse.parse_qs(approval_query)
        self.assertEqual(approval_parameters["limit"], ["20"])
        self.assertEqual(approval_parameters["page_token"], ["next page"])
        for bodiless in (11, 20):
            self.assertIsNone(transport.calls[bodiless][3])
            self.assertNotIn("Content-Type", transport.calls[bodiless][2])
        self.assertNotIn("Idempotency-Key", transport.calls[15][2])
        self.assertEqual(
            client.viewer_websocket_url("ses/a"),
            "wss://api.example/v1/sessions/ses%2Fa/viewer",
        )

        read = ScriptedTransport([response(200, wire("session", {"id": "ses-1"}))])
        BrowserdClient("https://api.example", transport=read).get_session(
            "ses-1", request_id="req-read"
        )
        self.assertEqual(read.calls[0][2]["X-Request-Id"], "req-read")

    def test_base_url_validation_and_viewer_url_secret_isolation(self):
        for base_url in (
            "/relative",
            "ftp://api.example",
            "https://user:password@api.example",
            "https://api.example?tenant=other",
            "https://api.example#fragment",
        ):
            with self.subTest(base_url=base_url):
                with self.assertRaises(ValueError):
                    BrowserdClient(base_url)
        client = BrowserdClient(
            "https://api.example/proxy/", token="secret-token"
        )
        viewer = __import__("urllib.parse").parse.urlsplit(
            client.viewer_websocket_url("ses/../other")
        )
        self.assertEqual(
            viewer.geturl(),
            "wss://api.example/proxy/v1/sessions/ses%2F..%2Fother/viewer",
        )
        self.assertIsNone(viewer.username)
        self.assertIsNone(viewer.password)
        self.assertEqual(viewer.query, "")
        self.assertEqual(viewer.fragment, "")
        self.assertNotIn("secret-token", viewer.geturl())

    def test_typed_error_envelope(self):
        transport = ScriptedTransport(
            [
                response(
                    409,
                    {
                        "error": {
                            "code": "idempotency_conflict",
                            "message": "different",
                            "retryable": False,
                            "details": {},
                            "trace_id": "trace-1",
                        }
                    },
                    {"X-Request-Id": "server-req"},
                )
            ]
        )
        client = BrowserdClient("https://api.example", transport=transport)
        with self.assertRaises(BrowserdError) as raised:
            client.get_session("ses-1")
        self.assertEqual(raised.exception.code, "idempotency_conflict")
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(raised.exception.trace_id, "trace-1")
        self.assertEqual(raised.exception.request_id, "server-req")

    def test_mutating_transport_uncertainty_and_outcome_unknown_are_never_replayed(self):
        uncertain = ScriptedTransport([OSError("reset"), response(200, {"status": "succeeded"})])
        client = BrowserdClient("https://api.example", transport=uncertain, max_retries=3)
        with self.assertRaises(DispatchUncertainError) as raised:
            client.create_action("ses-1", {"action": {"type": "click"}}, idempotency_key="idem-1")
        self.assertEqual(raised.exception.idempotency_key, "idem-1")
        self.assertEqual(len(uncertain.calls), 1)

        unknown = ScriptedTransport(
            [
                response(
                    200,
                    wire("action_unknown", {"action_id": "act-1"}),
                )
            ]
        )
        value = BrowserdClient(
            "https://api.example", transport=unknown, max_retries=3
        ).create_action("ses-1", {"action": {"type": "click"}})
        self.assertTrue(BrowserdClient.is_outcome_unknown(value))
        self.assertEqual(value["action_id"], "act-1")
        self.assertEqual(len(unknown.calls), 1)

    def test_download_token_transport_uncertainty_is_never_replayed(self):
        transport = ScriptedTransport(
            [OSError("reset"), response(200, {"token": "bad-replay"})]
        )
        client = BrowserdClient(
            "https://api.example", transport=transport, max_retries=3
        )
        with self.assertRaises(DispatchUncertainError) as raised:
            client.create_artifact_download_token(
                "ses/a", "art/a", request_id="req-download"
            )
        self.assertEqual(raised.exception.request_id, "req-download")
        self.assertEqual(len(transport.calls), 1)

    def test_artifact_metadata_read_is_replay_safe(self):
        artifact = {"id": "art-1", "state": "available", "display_filename": "첨부 문서.txt"}
        transport = ScriptedTransport(
            [
                OSError("reset"),
                response(
                    200, {"data": {"artifact": artifact}, "trace_id": "trace-artifact"}
                ),
            ]
        )
        client = BrowserdClient(
            "https://api.example",
            transport=transport,
            max_retries=1,
            sleep=lambda _: None,
        )
        self.assertEqual(
            client.get_artifact("ses-1", "art-1"), {**artifact, "trace_id": "trace-artifact"}
        )
        self.assertEqual(len(transport.calls), 2)

    def test_artifact_pages_decode_http_envelope_and_encode_cursor(self):
        first: ArtifactListPage = {
            "artifacts": [
                {"id": "art-1", "state": "available", "size_bytes": 0,
                 "content_type": "application/octet-stream", "display_filename": "한" * 85},
                {"id": "art-2", "state": "available", "display_filename": None},
                {"id": "art-3", "state": "available"},
            ],
            "next_cursor": "art/a?&after=other +한글",
        }
        last: ArtifactListPage = {"artifacts": [], "next_cursor": None}
        transport = ScriptedTransport([
            response(200, {"data": first, "trace_id": "trace-1"}),
            response(200, {"data": last, "trace_id": "trace-2"}),
        ])
        client = BrowserdClient("https://api.example/proxy/", transport=transport)
        page = client.list_artifacts("ses/a?&한글", request_id="req-list")
        self.assertEqual(page, {**first, "trace_id": "trace-1"})
        self.assertEqual(client.list_artifacts(
            "ses/a?&한글", after=page["next_cursor"], limit=100,
        ), {**last, "trace_id": "trace-2"})
        initial = urlsplit(transport.calls[0][1])
        self.assertEqual(initial.path,
                         "/proxy/v1/sessions/ses%2Fa%3F%26%ED%95%9C%EA%B8%80/artifacts")
        self.assertEqual(parse_qs(initial.query), {"limit": ["50"]})
        next_page = urlsplit(transport.calls[1][1])
        self.assertEqual(parse_qs(next_page.query),
                         {"after": [first["next_cursor"]], "limit": ["100"]})
        self.assertEqual(next_page.fragment, "")
        for method, _, headers, body, _ in transport.calls:
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            self.assertNotIn("Idempotency-Key", headers)
        self.assertEqual(transport.calls[0][2]["X-Request-Id"], "req-list")

    def test_invalid_page_limits_and_dot_identifiers_never_reach_transport(self):
        transport = ScriptedTransport([])
        client = BrowserdClient("https://api.example", transport=transport)
        for limit in (0, 101, -1, 1.5, float("nan"), float("inf"), True, "50"):
            for method in (client.list_sessions, client.list_approvals, client.list_events):
                with self.subTest(limit=limit, method=method), self.assertRaises(ValueError):
                    method(limit=limit)
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                client.list_artifacts("ses-1", limit=limit)
        with self.assertRaises(ValueError):
            client.list_artifacts("ses-1", limit=None)
        for identifier in ("", ".", ".."):
            for method in (client.list_artifacts, client.get_operation, client.close_session,
                           client.viewer_websocket_url, client.get_approval):
                with self.subTest(identifier=identifier, method=method), self.assertRaises(ValueError):
                    method(identifier)
            for method in (client.close_page, client.get_artifact, client.cancel_action):
                with self.subTest(identifier=identifier, method=method), self.assertRaises(ValueError):
                    method("ses-1", identifier)
        self.assertEqual(transport.calls, [])

    def test_session_iterator_skips_empty_filtered_pages_and_preserves_retry_identity(self):
        token = "opaque &+/="
        transport = ScriptedTransport([
            response(200, wire("sessions", {"sessions": [], "next_page_token": token})),
            OSError("reset"),
            response(200, wire("sessions")),
        ])
        client = BrowserdClient("https://api.example", transport=transport, sleep=lambda _: None)
        items = client.iter_sessions(lifecycle="ready", isolation="dedicated_process",
                                     metadata_key="run", limit=1, page_token="start")
        self.assertEqual(transport.calls, [])
        self.assertEqual(list(items), wire("sessions")["data"]["sessions"])
        self.assertEqual(len(transport.calls), 3)
        for call, expected in zip(transport.calls, ("start", token, token)):
            self.assertEqual(parse_qs(urlsplit(call[1]).query), {
                "lifecycle": ["ready"], "isolation": ["dedicated_process"],
                "metadata_key": ["run"], "limit": ["1"], "page_token": [expected],
            })
        ids = [call[2]["X-Request-Id"] for call in transport.calls]
        self.assertNotEqual(ids[0], ids[1])
        self.assertEqual(ids[1], ids[2])

    def test_collection_iterators_use_endpoint_cursors_without_prefetching(self):
        transport = ScriptedTransport([
            response(200, wire("approvals", {"next_page_token": "next"})),
            response(200, wire("approvals", {"approvals": [wire("approval")["data"]["approval"]]})),
            response(200, wire("artifacts", {"artifacts": [{"id": "one", "state": "available"}],
                                              "next_cursor": "one"})),
            response(200, wire("artifacts", {"artifacts": [{"id": "two", "state": "available"}]})),
        ])
        client = BrowserdClient("https://api.example", transport=transport)
        approvals = client.iter_approvals(state="pending", session_id="s/a", limit=2)
        self.assertEqual(list(approvals), [wire("approval")["data"]["approval"]])
        self.assertEqual(parse_qs(urlsplit(transport.calls[1][1]).query), {
            "session_id": ["s/a"], "state": ["pending"], "limit": ["2"], "page_token": ["next"],
        })
        artifacts = client.iter_artifacts("s/a", after="zero", limit=1)
        self.assertEqual(next(artifacts)["id"], "one")
        self.assertEqual(len(transport.calls), 3)
        self.assertEqual([item["id"] for item in artifacts], ["two"])
        self.assertEqual(len(transport.calls), 4)
        for call, expected in zip(transport.calls[2:], ("zero", "one")):
            url = urlsplit(call[1])
            self.assertEqual(url.path, "/v1/sessions/s%2Fa/artifacts")
            self.assertEqual(parse_qs(url.query), {"after": [expected], "limit": ["1"]})

    def test_repeated_continuations_fail_before_yielding_the_cyclic_page(self):
        transport = ScriptedTransport([
            response(200, wire("sessions", {"next_page_token": token})) for token in ("b", "a")
        ])
        client = BrowserdClient("https://api.example", transport=transport)
        sessions = client.iter_sessions(page_token="a")
        self.assertEqual(next(sessions)["id"], FIXTURE["ids"]["session"])
        with self.assertRaises(TransportError) as error:
            next(sessions)
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(error.exception.request_id, transport.calls[1][2]["X-Request-Id"])

    def test_only_idle_event_pages_may_keep_the_same_cursor(self):
        for cursor in (None, "old"):
            transport = ScriptedTransport([
                response(200, wire("event_page", {"events": [], "next_cursor": cursor})),
                response(200, wire("event_page", {"next_cursor": cursor})),
            ])
            client = BrowserdClient("https://api.example", transport=transport, sleep=lambda _: None)
            with self.assertRaises(TransportError) as error:
                next(client.iter_events(cursor="old", max_polls=2))
            self.assertEqual(len(transport.calls), 2)
            self.assertEqual(error.exception.request_id, transport.calls[1][2]["X-Request-Id"])

    def test_artifact_listing_retries_read_with_same_pagination_and_request_identity(self):
        page: ArtifactListPage = {"artifacts": [], "next_cursor": None}
        transport = ScriptedTransport([
            OSError("reset"), response(200, {"data": page, "trace_id": "trace-list"}),
        ])
        client = BrowserdClient("https://api.example", transport=transport,
                                max_retries=1, sleep=lambda _: None)
        self.assertEqual(client.list_artifacts(
            "ses-1", after="art-1", limit=1, request_id="req-list",
        ), {**page, "trace_id": "trace-list"})
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[0][1], transport.calls[1][1])
        for _, _, headers, _, _ in transport.calls:
            self.assertEqual(headers["X-Request-Id"], "req-list")
            self.assertNotIn("Idempotency-Key", headers)

    def test_retries_only_reads_and_explicit_pre_dispatch_errors(self):
        read = ScriptedTransport(
            [
                response(
                    503,
                    {
                        "error": {
                            "code": "worker_unavailable",
                            "message": "retry",
                            "retryable": True,
                            "details": {},
                            "trace_id": "t",
                        }
                    },
                ),
                response(200, wire("session", {"id": "ses-1"})),
            ]
        )
        client = BrowserdClient(
            "https://api.example",
            transport=read,
            max_retries=1,
            sleep=lambda _: None,
        )
        self.assertEqual(client.get_session("ses-1")["id"], "ses-1")
        self.assertEqual(len(read.calls), 2)
        action = ScriptedTransport(
            [
                response(
                    503,
                    {
                        "error": {
                            "code": "action_admission_timeout",
                            "message": "not dispatched",
                            "retryable": True,
                            "details": {},
                            "trace_id": "t",
                        }
                    },
                ),
                response(202, wire("action_queued", {"action_id": "act-1"})),
            ]
        )
        client = BrowserdClient(
            "https://api.example",
            transport=action,
            max_retries=1,
            sleep=lambda _: None,
        )
        client.create_action("ses-1", {"action": {"type": "screenshot"}})
        self.assertEqual(len(action.calls), 2)
        self.assertEqual(
            action.calls[0][2]["Idempotency-Key"],
            action.calls[1][2]["Idempotency-Key"],
        )

    def test_status_only_routing_failure_is_not_treated_as_pre_dispatch(self):
        transport = ScriptedTransport(
            [
                response(
                    503,
                    {
                        "error": {
                            "code": "worker_unavailable",
                            "message": "query action status",
                            "retryable": True,
                            "details": {},
                            "trace_id": "t-status",
                        }
                    },
                ),
                response(200, {"action_id": "act-2", "status": "succeeded"}),
            ]
        )
        client = BrowserdClient(
            "https://api.example",
            transport=transport,
            max_retries=2,
            sleep=lambda _: None,
        )
        with self.assertRaises(BrowserdError) as raised:
            client.create_action("ses-1", {"action": {"type": "click"}})
        self.assertEqual(raised.exception.code, "worker_unavailable")
        self.assertEqual(len(transport.calls), 1)

    def test_unrecognized_write_errors_preserve_dispatch_identity(self):
        replies = (
            Response(504, {}, b""),
            response(502, {"message": "upstream unavailable"}),
            response(503, {"error": {"code": "queue_timeout", "retryable": True}}),
        )
        for reply in replies:
            with self.subTest(reply=reply):
                transport = ScriptedTransport([reply, response(202, wire("action_queued"))])
                client = BrowserdClient(
                    "https://api.example", transport=transport, max_retries=1, sleep=lambda _: None
                )
                with self.assertRaises(DispatchUncertainError) as raised:
                    client.create_action("ses-1", {"action": {"type": "click"}})
                self.assertEqual(len(transport.calls), 1)
                headers = transport.calls[0][2]
                self.assertEqual(raised.exception.request_id, headers["X-Request-Id"])
                self.assertEqual(raised.exception.idempotency_key, headers["Idempotency-Key"])

    def test_undecodable_mutating_response_is_dispatch_uncertain(self):
        transport = ScriptedTransport([Response(200, {}, b"not-json")])
        client = BrowserdClient("https://api.example", transport=transport)
        with self.assertRaises(DispatchUncertainError) as raised:
            client.create_action(
                "ses-1",
                {"action": {"type": "click"}},
                request_id="req-bad",
            )
        self.assertEqual(raised.exception.request_id, "req-bad")
        self.assertEqual(len(transport.calls), 1)

    def test_operation_poll_and_event_resume(self):
        operations = ScriptedTransport(
            [
                response(200, wire("operation_queued", {"id": "op-1", "state": "creating"})),
                response(200, wire("operation_succeeded", {"id": "op-1"})),
            ]
        )
        client = BrowserdClient("https://api.example", transport=operations, sleep=lambda _: None)
        self.assertEqual(
            client.wait_for_operation("op-1", interval=0, max_polls=2)["state"],
            "succeeded",
        )
        events = ScriptedTransport(
            [
                response(
                    200,
                    wire("event_page", {"events": [{**FIXTURE["responses"]["event_page"]["data"]["events"][0], "event_id": "ev-1"}], "next_cursor": "cur-2"}),
                ),
                response(
                    200,
                    wire("event_page", {"events": [{**FIXTURE["responses"]["event_page"]["data"]["events"][0], "event_id": "ev-2"}], "next_cursor": "cur-3"}),
                ),
            ]
        )
        client = BrowserdClient("https://api.example", transport=events, sleep=lambda _: None)
        self.assertEqual(
            [
                event["event_id"]
                for event in client.iter_events(
                    cursor="cur-1", interval=0, max_polls=2
                )
            ],
            ["ev-1", "ev-2"],
        )
        self.assertIn("cursor=cur-2", events.calls[1][1])

    def test_event_resume_surfaces_retention_gap(self):
        events = ScriptedTransport(
            [
                response(
                    200,
                    wire("event_gap", {"next_cursor": "cur-latest"}),
                )
            ]
        )
        client = BrowserdClient("https://api.example", transport=events)
        with self.assertRaises(EventGapError) as raised:
            list(client.iter_events(cursor="cur-expired", max_polls=1))
        self.assertEqual(raised.exception.latest_cursor, "cur-latest")


if __name__ == "__main__":
    unittest.main()
