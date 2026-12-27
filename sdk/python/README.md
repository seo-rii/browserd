# browserd Python client

Standard-library-only client for every public browserd `/v1` HTTP route. It generates request and
idempotency IDs, decodes typed error envelopes, polls operations/actions, and resumes event polling.

```python
from browserd import BrowserdClient

client = BrowserdClient("https://browserd.example", token="service-capability")
created = client.create_session({
    "isolation": "shared_context", "workload_class_hint": "interactive",
    "viewport": {"width": 1280, "height": 720, "device_scale_factor": 1},
    "locale": "ko-KR", "timezone": "Asia/Seoul", "network_policy_id": "public-web-default",
    "network_class": "public", "dialog_policy": "auto_dismiss", "feature_profile": "standard",
    "ttl_seconds": 1800, "idle_timeout_seconds": 600, "metadata": {},
})
operation = client.wait_for_operation(created["id"])
if operation["state"] == "succeeded":
    print(operation["session"]["id"])
```

Successful HTTP responses use `{data, trace_id}`. Each SDK method validates and removes
that envelope and its resource wrapper once: session creation and operation methods return
`Operation`, session methods return `SessionResource`, and action methods return
`ActionResponse`. Lists retain their collection and continuation fields. Every returned
resource or list retains `trace_id`; operation polling also retains `session` and `failure`.
Session resources include equal `state` and `lifecycle` fields, requested/effective isolation,
and incarnation. Page resources retain target incarnation, document epoch and URL revision.
Events use `kind`, `resource` and `summary`; `next_cursor` advances polling and `gap` raises
`EventGapError`. Viewer ticket creation returns `ticket_issued` and download authorization
returns `download_token`.

A succeeded action can include `result` with any JSON value. Check for the key
before using it because the gateway may retain only the result digest, and
`None` is a valid JSON null result. A `failed_known` or `outcome_unknown`
response can include a string `reason`, such as `not_dispatched` or
`ambiguous_transport_loss`. Use the status to decide how to handle the outcome.

```python
from browserd import JsonValue

action = client.wait_for_action(session_id, action_id)
if action["status"] == "succeeded" and "result" in action:
    result: JsonValue = action["result"]
    if isinstance(result, dict) and "node_refs" in result:
        node_refs = result["node_refs"]
```

A malformed success response raises `TransportError` for reads and
`DispatchUncertainError` for mutations. It stops polling immediately and is never replayed.
The shared `sdk/fixtures/http_contract.json` is checked against the Rust HTTP renderer and
consumed by both SDK suites.

Mutating transport uncertainty raises `DispatchUncertainError` without replay. An
`outcome_unknown` action remains a normal terminal response and is never automatically retried.
Expired event cursors raise `EventGapError` so callers can poll authoritative resource state.
Writes stop at redirects so the HTTP client cannot send a second request or change its
method. Custom transports must preserve that behavior.

Base URLs must be HTTP(S) and cannot contain credentials, query parameters, or fragments.

Run tests with `PYTHONPATH=. python3 -m unittest discover -s tests -v`.

To test both SDKs against the Rust HTTP router on loopback, run the following
from the repository root with Python 3.11+ and Node.js 22.18+ on your PATH.

```sh
cargo test --locked -p browserd-http --test transport sdk_loopback:: -- --ignored --test-threads=2
```

Query a nested iframe, including an out-of-process iframe, with `frame_path`.
Each CSS selector in the path must match exactly one frame element in the current
document. The final `selector` queries that frame's document and returns opaque
`node_refs` for subsequent node actions on the same `page_id`. Omit `frame_path`
or pass `[]` to query the main document. Paths allow at most 8 selectors, each at
most 8,192 UTF-8 bytes, with a combined limit of 32,768 bytes. A missing or
ambiguous frame is rejected. `fill_secret` and `set_files` support main-document
nodes only.

```python
client.create_action(session_id, {
    "page_id": page_id,
    "if_session_incarnation": session_incarnation,
    "execution_timeout_ms": 30_000,
    "action": {
        "type": "query_all",
        "frame_path": ["iframe#checkout", "iframe[name=address]"],
        "selector": "input[name=city]",
    },
})
```

## Iterate over collections

Use `iter_sessions`, `iter_approvals` or `iter_artifacts` to read one item at a time.
Each iterator keeps the initial filters, follows continuations across empty pages
and requests another page only when needed. The `limit` argument sets the page size
(1 to 100, default 50). Pass `page_token` for sessions or approvals, or `after` for
artifacts, to resume a previous listing with the same filters.

```python
for session in client.iter_sessions(lifecycle="ready", metadata_key="run", limit=25):
    print(session["id"])
```

Each page has its own request ID, reused on read retries. A repeated continuation
raises `TransportError` before yielding items from that page. For event polling,
an empty page may keep the previous cursor. A nonempty page without an advancing
cursor raises `TransportError` unless the gateway reports a retention gap.

## Artifacts

List session artifacts, including browser downloads after scan and publication, with
`list_artifacts`. It returns an `ArtifactListPage` containing `artifacts` and `next_cursor`.
The default page size is 50; `limit` must be an integer from 1 to 100. Pass `next_cursor`
as `after` to continue, and stop when it is `None`.
`get_artifact` returns the same metadata shape as each list item. `display_filename`
is the original upload basename when available; it may be `None` or absent for
unnamed artifacts. It is display metadata; downloads use the fixed `artifact.bin` filename.

```python
page = client.list_artifacts("ses-...", limit=50)
for artifact in page["artifacts"]:
    print(artifact["id"], artifact["size_bytes"])
if page["next_cursor"] is not None:
    next_page = client.list_artifacts("ses-...", after=page["next_cursor"])
```

To read a stored artifact as `bytes`, request a token and consume it once.
The method buffers the complete file. Request a fresh token after an interrupted download.

```python
ticket = client.create_artifact_download_token(session_id, artifact_id)
data = client.get_artifact_content(session_id, artifact_id, ticket["download_token"])
```

Use a Chromium session for the following three examples. Session creation
returns an operation. Poll with `wait_for_operation` if necessary. The wait
preference is supported only on action submission.

Attach available artifacts from the same session to a file input obtained with
`query_all`. The capability needs `browser:act` and `artifact:read`. File paths
are managed by the server; send only artifact IDs. Upload basenames are preserved.

```python
client.create_action(session_id, {
    "page_id": page_id,
    "if_session_incarnation": session_incarnation,
    "execution_timeout_ms": 30000,
    "action": {
        "type": "set_files", "node_ref": input_node_ref,
        "artifact_ids": [artifact_id]
    }
})
```

Fill a configured credential reference with `browser:act` and `secret:use`.
The worker must grant the tenant and principal access at the exact page origin.
Send the reference and node handle; keep the value in the worker's private provider.

```python
client.create_action(session_id, {
    "page_id": page_id,
    "if_session_incarnation": session_incarnation,
    "execution_timeout_ms": 30000,
    "action": {
        "type": "fill_secret", "node_ref": input_node_ref,
        "secret_ref": "login/password"
    }
})
```

Create a checkpoint with `browser:act` and `checkpoint:create`. List exact origins
whose owned pages have the desired `localStorage`; omit the list for cookies only.
Poll the returned action until it succeeds, then use `result["checkpoint_ref"]`
in a new `create_session` request. Restoration additionally needs `checkpoint:read`.
It creates a new session and requires the same tenant and Chromium artifact.

```python
client.create_action(session_id, {
    "page_id": page_id,
    "if_session_incarnation": session_incarnation,
    "execution_timeout_ms": 30000,
    "action": {"type": "checkpoint", "origins": ["https://example.test"]}
})
# After polling the action and reading its checkpoint_ref:
client.create_session({**session_options, "checkpoint_ref": checkpoint_ref})
```

Omit `backend` to use the server’s default for the requested session settings.
Eligible single-page sessions use Kitesurf. Pass `"requires_file_transfer": True`
at creation if the workflow attaches files to a web page or collects browser downloads.
The server selects Chromium for that session. Uploading artifacts to browserd or
retrieving stored artifacts works with either engine.
For an explicit engine, pass `"backend": "kitesurf"` or `"backend": "chromium"`.
Use Chromium for checkpoints and viewer control. When retrying with the same
idempotency key, keep the request body unchanged. [Session backend selection](../../README.md#session-backend-selection)

## Viewer handshake

Issue a ticket over HTTPS immediately before each handshake. The default
transport retains the gateway's single-use cookie in `client.viewer_cookie_jar`.
A custom transport must handle its own cookies. Pass the matching Cookie header
to your WebSocket library for the exact WSS URL, with the allowed Origin and
redirects disabled. Keep cookies and handshake headers out of logs.

```python
from urllib.request import Request

client.create_viewer_ticket(session_id, {
    "session_incarnation": session_incarnation,
    "scopes": {"read": True, "control": False, "admin": False},
    "ttl_seconds": 60,
})
handshake = Request(client.viewer_websocket_url(session_id))
client.viewer_cookie_jar.add_cookie_header(handshake)
if not handshake.has_header("Cookie"):
    raise RuntimeError("No viewer cookie matches the secure WebSocket URL")
# Connect using handshake.full_url and dict(handshake.header_items()).
```

## Webhook management

Use `get_webhook_endpoint`, `put_webhook_endpoint`, `resume_webhook_endpoint` and `delete_webhook_endpoint` to manage the tenant webhook. Supply `expected_revision` when replacing, resuming or deleting an endpoint. Each mutation generates an idempotency key unless you pass one. Reuse the original key and body when recovering an uncertain write. Only PUT returns `signing_secret`. Store it privately and keep it out of logs.

## Session requirements

Include `"required_features": ["viewer", "checkpoint"]` in the session creation
body to require an engine that supports both features. An explicit incompatible
`backend` fails admission. The [versioned capability list](../../docs/backend-capabilities.v1.json)
describes engine support for workflow requirements. Local installation, policy,
access grants and individual action options can impose additional limits.
Retries must retain the same requirements and idempotency key.

## Gateway support

The bundled gateway rejects session reconnect and ownership transfer with
`invalid_request` and `details.reason = "unsupported_operation"`. Do not retry
these calls. For action resolution, supply `resolution` and `basis`. The v1
gateway rejects a separate `note` string.
