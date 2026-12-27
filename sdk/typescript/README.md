# browserd TypeScript client

Dependency-free client for the public browserd `/v1` API. It uses the platform `fetch`, generates
`X-Request-Id` and idempotency keys, provides operation/action polling and resumable event polling,
and exposes every public HTTP route in `SPEC.md`.

```ts
import { BrowserdClient } from "@browserd/client";

const client = new BrowserdClient({ baseUrl: "https://browserd.example", token: process.env.BROWSERD_TOKEN });
const created = await client.createSession({
  isolation: "shared_context", workload_class_hint: "interactive",
  viewport: { width: 1280, height: 720, device_scale_factor: 1 },
  locale: "ko-KR", timezone: "Asia/Seoul", network_policy_id: "public-web-default",
  network_class: "public", dialog_policy: "auto_dismiss", feature_profile: "standard",
  ttl_seconds: 1800, idle_timeout_seconds: 600, metadata: {},
});
const operation = await client.waitForOperation(created.id);
if (operation.state === "succeeded") console.log(operation.session?.id);
```

Successful HTTP responses use `{ data, trace_id }`. Each SDK method validates and removes
that envelope and its resource wrapper once: session creation and operation methods return
`Operation`, session methods return `SessionResource`, and action methods return
`ActionResponse`. Lists retain their collection and continuation fields. Every returned
resource or list retains `trace_id`; operation polling also retains `session` and `failure`.
Session resources include equal `state` and `lifecycle` fields, requested/effective isolation,
and incarnation. Page resources retain target incarnation, document epoch and URL revision.
Events use `kind`, `resource` and `summary`; `next_cursor` advances polling and `gap` raises
`EventGapError`. Viewer ticket creation returns `ticket_issued` and download authorization
returns `download_token`.

A succeeded action can include `result` with any JSON value. Check for
`undefined` before using it because the gateway may retain only the result
digest, and `null` is a valid result. A `failed_known` or `outcome_unknown`
response can include a string `reason`, such as `not_dispatched` or
`ambiguous_transport_loss`. Use the status to decide how to handle the outcome.

```ts
const action = await client.waitForAction(sessionId, actionId);
if (action.status === "succeeded" && action.result !== undefined) {
  const result = action.result;
  if (result !== null && typeof result === "object" && !Array.isArray(result)) {
    const nodeRefs = result.node_refs;
  }
}
```

A malformed success response raises `TransportError` for reads and
`DispatchUncertainError` for mutations. It stops polling immediately and is never replayed.
The shared `sdk/fixtures/http_contract.json` is checked against the Rust HTTP renderer and
consumed by both SDK suites.

Writes use manual Fetch redirect handling so the client cannot send a second request or
change its method. Custom Fetch implementations must honor the supplied redirect option.

Safety behavior is deliberately conservative:

- a transport failure during a mutating request raises `DispatchUncertainError` and is never replayed;
- `status: "outcome_unknown"` is returned as a terminal `ActionResponse`, never thrown or retried;
- only reads/idempotent deletes and explicitly known pre-dispatch error codes are retried;
- event retention gaps raise `EventGapError`; callers must poll authoritative resource state.
- base URLs must be HTTP(S) and cannot contain credentials, query parameters, or fragments.

Run tests with `npm test` on Node.js 22.18 or newer.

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

```ts
await client.createAction(sessionId, {
  page_id: pageId,
  if_session_incarnation: sessionIncarnation,
  execution_timeout_ms: 30_000,
  action: {
    type: "query_all",
    frame_path: ["iframe#checkout", "iframe[name=address]"],
    selector: "input[name=city]",
  },
});
```

## Iterate over collections

Use `iterSessions`, `iterApprovals` or `iterArtifacts` to read one item at a time.
Each iterator keeps the initial filters, follows continuations across empty pages
and requests another page only when needed. The `limit` option sets the page size
(1 to 100, default 50). Pass `pageToken` for sessions or approvals, or `after` for
artifacts, to resume a previous listing with the same filters.

```ts
for await (const session of client.iterSessions({ lifecycle: "ready", metadataKey: "run", limit: 25 })) {
  console.log(session.id);
}
```

Pass an `AbortSignal` as `signal` to cancel a list request or iteration. Cancellation
rejects with the signal's reason and stops delivery of buffered items.
Each page has its own request ID, reused on read retries. A repeated continuation
raises `TransportError` before yielding items from that page. For event polling,
an empty page may keep the previous cursor. A nonempty page without an advancing
cursor raises `TransportError` unless the gateway reports a retention gap.

## Artifacts

List session artifacts, including browser downloads after scan and publication, with
`listArtifacts`. It returns an `ArtifactListPage` containing `artifacts` and `next_cursor`.
The default page size is 50; `limit` must be an integer from 1 to 100. Pass `next_cursor`
as `after` to continue, and stop when it is `null`.
`getArtifact` returns the same metadata shape as each list item. `display_filename`
is the original upload basename when available; it may be `null` or absent for
unnamed artifacts. It is display metadata; downloads use the fixed `artifact.bin` filename.

```ts
const page = await client.listArtifacts("ses-...", { limit: 50 });
for (const artifact of page.artifacts) console.log(artifact.id, artifact.size_bytes);
if (page.next_cursor !== null) {
  const nextPage = await client.listArtifacts("ses-...", { after: page.next_cursor });
}
```

To read a stored artifact as a `Uint8Array`, request a token and consume it once.
The method buffers the complete file and accepts an optional `AbortSignal`. Request
a fresh token after an interrupted download.

```ts
const { download_token } = await client.createArtifactDownloadToken(sessionId, artifactId);
const bytes = await client.getArtifactContent(sessionId, artifactId, download_token);
```

Use a Chromium session for the following three examples. Session creation
returns an operation. Poll with `waitForOperation` if necessary. The wait
preference is supported only on action submission.

Attach available artifacts from the same session to a file input obtained with
`query_all`. The capability needs `browser:act` and `artifact:read`. File paths
are managed by the server; send only artifact IDs. Upload basenames are preserved.

```ts
await client.createAction(sessionId, {
  "page_id": pageId,
  "if_session_incarnation": sessionIncarnation,
  "execution_timeout_ms": 30000,
  "action": { "type": "set_files", "node_ref": inputNodeRef, "artifact_ids": [artifactId] }
});
```

Fill a configured credential reference with `browser:act` and `secret:use`.
The worker must grant the tenant and principal access at the exact page origin.
Send the reference and node handle; keep the value in the worker's private provider.

```ts
await client.createAction(sessionId, {
  "page_id": pageId,
  "if_session_incarnation": sessionIncarnation,
  "execution_timeout_ms": 30000,
  "action": { "type": "fill_secret", "node_ref": inputNodeRef, "secret_ref": "login/password" }
});
```

Create a checkpoint with `browser:act` and `checkpoint:create`. List exact origins
whose owned pages have the desired `localStorage`; omit the list for cookies only.
Poll the returned action until it succeeds, then use `result.checkpoint_ref` in
a new `createSession` request. Restoration additionally needs `checkpoint:read`.
It creates a new session and requires the same tenant and Chromium artifact.

```ts
await client.createAction(sessionId, {
  "page_id": pageId,
  "if_session_incarnation": sessionIncarnation,
  "execution_timeout_ms": 30000,
  "action": { "type": "checkpoint", "origins": ["https://example.test"] }
});
// After polling the action and reading its checkpoint_ref:
await client.createSession({ ...sessionOptions, checkpoint_ref: checkpointRef });
```

Omit `backend` to use the server’s default for the requested session settings.
Eligible single-page sessions use Kitesurf. Pass `"requires_file_transfer": true`
at creation if the workflow attaches files to a web page or collects browser downloads.
The server selects Chromium for that session. Uploading artifacts to browserd or
retrieving stored artifacts works with either engine.
For an explicit engine, pass `"backend": "kitesurf"` or `"backend": "chromium"`.
Use Chromium for checkpoints and viewer control. When retrying with the same
idempotency key, keep the request body unchanged. [Session backend selection](../../README.md#session-backend-selection)

## Webhook management

Use `getWebhookEndpoint`, `putWebhookEndpoint`, `resumeWebhookEndpoint` and `deleteWebhookEndpoint` to manage the tenant webhook. Supply `expected_revision` when replacing, resuming or deleting an endpoint. Each mutation generates an idempotency key unless you pass one. Reuse the original key and body when recovering an uncertain write. Only PUT returns `signing_secret`. Store it privately and keep it out of logs.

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
