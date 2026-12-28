import assert from "node:assert/strict";
import { getEventListeners, once } from "node:events";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  BrowserdClient,
  BrowserdError,
  DispatchUncertainError,
  EventGapError,
  TransportError,
  type ArtifactListPage,
  type FetchLike,
  type JsonValue,
} from "../src/index.ts";

type Call = { url: string; init: RequestInit };

const fixture = JSON.parse(readFileSync(new URL("../../fixtures/http_contract.json", import.meta.url), "utf8"));
function wire(name: string, changes: Record<string, unknown> = {}, traceId = fixture.ids.trace): unknown {
  const response = structuredClone(fixture.responses[name]);
  const wrapper = ["operation", "session", "page", "ownership", "artifact", "approval"].find((key) => Object.hasOwn(response.data, key));
  Object.assign(wrapper ? response.data[wrapper] : response.data, changes);
  response.trace_id = traceId;
  return response;
}

function jsonResponse(status: number, body: unknown, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function scripted(responses: Array<Response | Error>): { fetch: FetchLike; calls: Call[] } {
  const calls: Call[] = [];
  const fetch: FetchLike = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    const next = responses.shift();
    if (next instanceof Error) throw next;
    if (!next) throw new Error("unexpected request");
    return next;
  };
  return { fetch, calls };
}

test("default fetch stops at mutation redirects", async () => {
  const calls: string[] = [];
  let status = 307;
  const server = createServer((req, res) => {
    calls.push(`${req.method} ${req.url}`);
    req.resume();
    if (req.url?.endsWith("/uploads")) {
      res.writeHead(status, { location: "/complete" }).end();
    } else {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(wire("artifact")));
    }
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address === "object");
    const client = new BrowserdClient({ baseUrl: `http://127.0.0.1:${address.port}` });
    for (status of [307, 308, 301, 302, 303]) {
      calls.length = 0;
      await assert.rejects(
        client.createArtifactUpload("s", { display_filename: "fixture" }, { requestId: "request" }),
        (error) => error instanceof DispatchUncertainError && error.requestId === "request",
      );
      assert.deepEqual(calls, ["POST /v1/sessions/s/artifacts/uploads"]);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("artifact content consumes its token once and returns binary bytes", async () => {
  const token = "a".repeat(64);
  for (const bytes of [new Uint8Array([0, 255, 10]), new Uint8Array()]) {
    const transport = scripted([new Response(bytes, { headers: {
      "content-type": "application/octet-stream", "content-length": String(bytes.length),
    } })]);
    const client = new BrowserdClient({ baseUrl: "https://api.example/prefix", token: "capability", fetch: transport.fetch });
    const { signal } = new AbortController();
    assert.deepEqual(await client.getArtifactContent("s/a", "f/a", token, { requestId: "request", signal }), bytes);
    const { url, init } = transport.calls[0];
    assert.equal(url, "https://api.example/prefix/v1/sessions/s%2Fa/artifacts/f%2Fa/content");
    assert.equal(init.method, "GET");
    assert.equal(init.redirect, "error");
    assert.equal(init.signal, signal);
    const headers = new Headers(init.headers);
    assert.equal(headers.get("authorization"), "Bearer capability");
    assert.equal(headers.get("x-browserd-download-token"), token);
    assert.equal(headers.get("x-request-id"), "request");
  }
  for (const [reply, failure] of [
    [new Response(new Uint8Array([1]), { headers: { "content-type": "application/octet-stream", "content-length": "10" } }), TransportError],
    [jsonResponse(200, wire("artifact")), TransportError],
    [new Response(new ReadableStream({ start(controller) { controller.error(new Error("incomplete body")); } }), {
      headers: { "content-type": "application/octet-stream" },
    }), TransportError],
    [new Error("connection lost"), TransportError],
    [jsonResponse(503, { error: { code: "overloaded", message: "busy", retryable: true } }), BrowserdError],
  ] as const) {
    const transport = scripted([reply]);
    const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
    await assert.rejects(client.getArtifactContent("s", "f", token), failure);
    assert.equal(transport.calls.length, 1);
  }
});

test("query_all forwards frame paths without adding one to legacy actions", async () => {
  const transport = scripted(Array.from({ length: 3 }, () => jsonResponse(200, wire("action_queued", {
    action_id: "act-query", status: "succeeded",
  }))));
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  for (const action of [
    { type: "query_all" as const, selector: "input" },
    { type: "query_all" as const, selector: "input", frame_path: [] },
    { type: "query_all" as const, selector: "input", frame_path: ["iframe#outer", "iframe#inner"] },
  ]) {
    const body = { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action };
    await client.createAction("session-1", body);
    assert.deepEqual(JSON.parse(String(transport.calls.at(-1)?.init.body)), body);
  }
  assert.equal(Object.hasOwn(JSON.parse(String(transport.calls[0].init.body)).action, "frame_path"), false);
});

test("matches every API public route with escaped identifiers and bounded query parameters", async () => {
  const responses = ["operation_queued", "operation_queued", "operation_queued", "sessions", "session", "session", "ownership", "ownership", "pages", "page", "page_deleted", "page", "action_queued", "action_queued", "action_queued", "action_queued", "event_page", "viewer_ticket", "artifact", "artifact", "artifact_download", "approvals", "approval", "approval"].map((name) => jsonResponse(200, wire(name)));
  const transport = scripted(responses);
  const client = new BrowserdClient({ baseUrl: "https://api.example/", token: "secret", fetch: transport.fetch });

  await client.createSession({ isolation: "shared_context" }, { idempotencyKey: "idem-session" });
  await client.getOperation("op/a");
  await client.cancelOperation("op/a");
  await client.listSessions({ lifecycle: "ready", limit: 50, pageToken: "next token" });
  await client.getSession("ses/a");
  await client.closeSession("ses/a");
  await client.reconnectSession("ses/a", { token: "reconnect-token", binding: "client-1" });
  await client.transferSession("ses/a", { new_worker_id: "worker-1", new_worker_epoch: 2 });
  await client.listPages("ses/a");
  await client.createPage("ses/a", { url: "about:blank" });
  await client.closePage("ses/a", "pg/a");
  await client.activatePage("ses/a", "pg/a");
  await client.createAction("ses/a", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "navigate", url: "https://example.com" } }, { idempotencyKey: "idem-action", waitMs: 30_000 });
  await client.getAction("ses/a", "act/a");
  await client.cancelAction("ses/a", "act/a");
  await client.resolveAction("ses/a", "act/a", { resolution: "abandoned", basis: "caller_choice" });
  await client.listEvents({ cursor: "cur/a", limit: 25 });
  await client.createViewerTicket("ses/a", { scope: "viewer:read" });
  await client.createArtifactUpload("ses/a", { filename: "file.txt", content_type: "text/plain" });
  await client.getArtifact("ses/a", "art/a");
  await client.createArtifactDownloadToken("ses/a", "art/a");
  await client.listApprovals({ state: "pending", sessionId: "ses/a", limit: 20, pageToken: "next page" });
  await client.getApproval("apr/a");
  await client.decideApproval("apr/a", { decision: "approve", reason: "verified" });

  assert.deepEqual(transport.calls.map((call) => [call.init.method, new URL(call.url).pathname]), [
    ["POST", "/v1/sessions"], ["GET", "/v1/operations/op%2Fa"], ["DELETE", "/v1/operations/op%2Fa"],
    ["GET", "/v1/sessions"], ["GET", "/v1/sessions/ses%2Fa"], ["DELETE", "/v1/sessions/ses%2Fa"],
    ["POST", "/v1/sessions/ses%2Fa/reconnect"], ["POST", "/v1/sessions/ses%2Fa/transfer"],
    ["GET", "/v1/sessions/ses%2Fa/pages"], ["POST", "/v1/sessions/ses%2Fa/pages"],
    ["DELETE", "/v1/sessions/ses%2Fa/pages/pg%2Fa"], ["POST", "/v1/sessions/ses%2Fa/pages/pg%2Fa/activate"],
    ["POST", "/v1/sessions/ses%2Fa/actions"], ["GET", "/v1/sessions/ses%2Fa/actions/act%2Fa"],
    ["DELETE", "/v1/sessions/ses%2Fa/actions/act%2Fa"],
    ["POST", "/v1/sessions/ses%2Fa/actions/act%2Fa/resolve"], ["GET", "/v1/events"],
    ["POST", "/v1/sessions/ses%2Fa/viewer-ticket"], ["POST", "/v1/sessions/ses%2Fa/artifacts/uploads"],
    ["GET", "/v1/sessions/ses%2Fa/artifacts/art%2Fa"],
    ["POST", "/v1/sessions/ses%2Fa/artifacts/art%2Fa/download"],
    ["GET", "/v1/approvals"], ["GET", "/v1/approvals/apr%2Fa"], ["POST", "/v1/approvals/apr%2Fa/decision"],
  ]);
  assert.equal(new Headers(transport.calls[12]!.init.headers).get("prefer"), "wait=30000");
  assert.equal(new URL(transport.calls[3]!.url).searchParams.get("page_token"), "next token");
  assert.equal(new URL(transport.calls[21]!.url).searchParams.get("limit"), "20");
  assert.equal(new URL(transport.calls[21]!.url).searchParams.get("page_token"), "next page");
  for (const bodiless of [11, 20]) {
    assert.equal(transport.calls[bodiless]!.init.body, undefined);
    assert.equal(
      new Headers(transport.calls[bodiless]!.init.headers).get("content-type"),
      null,
    );
  }
  assert.equal(
    new Headers(transport.calls[15]!.init.headers).get("idempotency-key"),
    null,
  );
  assert.equal(client.viewerWebSocketUrl("ses/a"), "wss://api.example/v1/sessions/ses%2Fa/viewer");
});

test("validates base URL and never propagates credentials, token, query, or fragment", () => {
  for (const baseUrl of [
    "/relative",
    "ftp://api.example",
    "https://user:password@api.example",
    "https://api.example?tenant=other",
    "https://api.example#fragment",
  ]) {
    assert.throws(() => new BrowserdClient({ baseUrl }));
  }
  const client = new BrowserdClient({
    baseUrl: "https://api.example/proxy/",
    token: "secret-token",
    fetch: async () => jsonResponse(200, {}),
  });
  const viewer = new URL(client.viewerWebSocketUrl("ses/../other"));
  assert.equal(viewer.href, "wss://api.example/proxy/v1/sessions/ses%2F..%2Fother/viewer");
  assert.equal(viewer.username, "");
  assert.equal(viewer.password, "");
  assert.equal(viewer.search, "");
  assert.equal(viewer.hash, "");
  assert.equal(viewer.href.includes("secret-token"), false);
});

test("sets authorization, request ID, idempotency and Prefer headers", async () => {
  const transport = scripted([jsonResponse(202, wire("operation_queued", { id: "op-1" }, "trace-1"))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", token: "token", fetch: transport.fetch });
  await client.createSession({ backend: "chromium", requires_file_transfer: false }, { requestId: "req-1", idempotencyKey: "idem-1" });
  assert.deepEqual(JSON.parse(String(transport.calls[0]!.init.body)), { backend: "chromium" });
  const headers = new Headers(transport.calls[0]!.init.headers);
  assert.equal(headers.get("authorization"), "Bearer token");
  assert.equal(headers.get("x-request-id"), "req-1");
  assert.equal(headers.get("idempotency-key"), "idem-1");
  assert.equal(headers.has("prefer"), false);
  for (const waitMs of [0, 500]) {
    // @ts-expect-error wait is action-only, even from JavaScript callers
    await assert.rejects(client.createSession({}, { waitMs }), TypeError);
  }
  assert.equal(transport.calls.length, 1);

  const read = scripted([jsonResponse(200, wire("session", { id: "ses-1" }))]);
  const readClient = new BrowserdClient({ baseUrl: "https://api.example", fetch: read.fetch });
  await readClient.getSession("ses-1", { requestId: "req-read" });
  assert.equal(new Headers(read.calls[0]!.init.headers).get("x-request-id"), "req-read");
});

test("raises a typed error envelope with response request ID", async () => {
  const transport = scripted([jsonResponse(409, { error: { code: "idempotency_conflict", message: "different body", retryable: false, details: { field: "action" }, trace_id: "trace-2" } }, { "x-request-id": "req-server" })]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  await assert.rejects(client.getSession("ses-1"), (error: unknown) => {
    assert.ok(error instanceof BrowserdError);
    assert.equal(error.code, "idempotency_conflict");
    assert.equal(error.status, 409);
    assert.equal(error.retryable, false);
    assert.equal(error.traceId, "trace-2");
    assert.equal(error.requestId, "req-server");
    return true;
  });
});

test("never replays a mutating action after transport dispatch uncertainty", async () => {
  const transport = scripted([new TypeError("connection reset"), jsonResponse(200, { status: "succeeded" })]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 3 });
  await assert.rejects(
    client.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "click", node_ref: "node-1" } }, { idempotencyKey: "idem-1", requestId: "req-1" }),
    (error: unknown) => error instanceof DispatchUncertainError && error.idempotencyKey === "idem-1",
  );
  assert.equal(transport.calls.length, 1);
});

test("never replays artifact download-token creation after dispatch uncertainty", async () => {
  const transport = scripted([new TypeError("connection reset"), jsonResponse(200, { token: "bad-replay" })]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 3 });
  await assert.rejects(
    client.createArtifactDownloadToken("ses/a", "art/a", { requestId: "req-download" }),
    (error: unknown) => error instanceof DispatchUncertainError && error.requestId === "req-download",
  );
  assert.equal(transport.calls.length, 1);
});

test("retries replay-safe artifact metadata reads", async () => {
  const artifact = { id: "art-1", state: "available", display_filename: "첨부 문서.txt" };
  const transport = scripted([
    new TypeError("connection reset"),
    jsonResponse(200, { data: { artifact }, trace_id: "trace-artifact" }),
  ]);
  const client = new BrowserdClient({
    baseUrl: "https://api.example",
    fetch: transport.fetch,
    maxRetries: 1,
    sleep: async () => {},
  });
  assert.deepEqual(await client.getArtifact("ses-1", "art-1"), { ...artifact, trace_id: "trace-artifact" });
  assert.equal(transport.calls.length, 2);
});

test("lists artifact pages using the HTTP envelope and an encoded continuation cursor", async () => {
  const first: ArtifactListPage = {
    artifacts: [
      { id: "art-1", state: "available", size_bytes: 0, content_type: "application/octet-stream", display_filename: "한".repeat(85) },
      { id: "art-2", state: "available", display_filename: null },
      { id: "art-3", state: "available" },
    ],
    next_cursor: "art/a?&after=other +한글",
  };
  const last: ArtifactListPage = { artifacts: [], next_cursor: null };
  const transport = scripted([
    jsonResponse(200, { data: first, trace_id: "trace-1" }),
    jsonResponse(200, { data: last, trace_id: "trace-2" }),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example/proxy/", fetch: transport.fetch });
  const page = await client.listArtifacts("ses/a?&한글", { requestId: "req-list" });
  assert.deepEqual(page, { ...first, trace_id: "trace-1" });
  assert.deepEqual(await client.listArtifacts("ses/a?&한글", { after: page.next_cursor!, limit: 100 }), { ...last, trace_id: "trace-2" });
  const initial = new URL(transport.calls[0]!.url);
  assert.equal(initial.pathname, "/proxy/v1/sessions/ses%2Fa%3F%26%ED%95%9C%EA%B8%80/artifacts");
  assert.deepEqual([...initial.searchParams], [["limit", "50"]]);
  const next = new URL(transport.calls[1]!.url);
  assert.deepEqual([...next.searchParams], [["after", first.next_cursor], ["limit", "100"]]);
  assert.equal(next.hash, "");
  for (const call of transport.calls) {
    assert.equal(call.init.method, "GET");
    assert.equal(call.init.body, undefined);
    assert.equal(new Headers(call.init.headers).get("idempotency-key"), null);
  }
  assert.equal(new Headers(transport.calls[0]!.init.headers).get("x-request-id"), "req-list");
});

test("rejects invalid page limits and dot path identifiers before transport", async () => {
  const transport = scripted([]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  for (const limit of [0, 101, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(client.listArtifacts("ses-1", { limit }), RangeError);
    await assert.rejects(client.listApprovals({ limit }), RangeError);
    await assert.rejects(client.listSessions({ limit }), RangeError);
    await assert.rejects(client.listEvents({ limit }), RangeError);
  }
  for (const id of ["", ".", ".."]) {
    await assert.rejects(client.listArtifacts(id), TypeError);
    await assert.rejects(client.getOperation(id), TypeError);
    await assert.rejects(client.closeSession(id), TypeError);
    await assert.rejects(client.getApproval(id), TypeError);
    await assert.rejects(client.closePage("s", id), TypeError);
    await assert.rejects(client.getArtifact("s", id), TypeError);
    await assert.rejects(client.cancelAction("s", id), TypeError);
    assert.throws(() => client.viewerWebSocketUrl(id), TypeError);
  }
  assert.equal(transport.calls.length, 0);
});

test("iterSessions follows empty filtered pages, preserving filters and retry identity", async () => {
  const token = "opaque &+/=";
  const transport = scripted([
    jsonResponse(200, wire("sessions", { sessions: [], next_page_token: token })),
    new Error("reset"),
    jsonResponse(200, wire("sessions")),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, sleep: async () => {} });
  const options = { lifecycle: "ready" as const, isolation: "dedicated_process" as const, metadataKey: "run", limit: 1, pageToken: "start" };
  const items = client.iterSessions(options);
  options.metadataKey = "different";
  assert.equal(transport.calls.length, 0);
  const sessions = [];
  for await (const session of items) sessions.push(session);
  assert.deepEqual(sessions, fixture.responses.sessions.data.sessions);
  assert.equal(transport.calls.length, 3);
  for (const [index, call] of transport.calls.entries()) {
    assert.deepEqual(Object.fromEntries(new URL(call.url).searchParams), {
      lifecycle: "ready", isolation: "dedicated_process", metadata_key: "run", limit: "1", page_token: index ? token : "start",
    });
  }
  const ids = transport.calls.map(call => new Headers(call.init.headers).get("x-request-id"));
  assert.notEqual(ids[0], ids[1]);
  assert.equal(ids[1], ids[2]);
});

test("collection iterators use endpoint cursors without prefetching", async () => {
  const transport = scripted([
    jsonResponse(200, wire("approvals", { next_page_token: "next" })),
    jsonResponse(200, wire("approvals", { approvals: [fixture.responses.approval.data.approval] })),
    jsonResponse(200, wire("artifacts", { artifacts: [{ id: "one", state: "available" }], next_cursor: "one" })),
    jsonResponse(200, wire("artifacts", { artifacts: [{ id: "two", state: "available" }] })),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  const approvals = [];
  for await (const item of client.iterApprovals({ state: "pending", sessionId: "s/a", limit: 2 })) approvals.push(item);
  assert.deepEqual(approvals, [fixture.responses.approval.data.approval]);
  assert.deepEqual(Object.fromEntries(new URL(transport.calls[1].url).searchParams), {
    session_id: "s/a", state: "pending", limit: "2", page_token: "next",
  });
  const artifacts = client.iterArtifacts("s/a", { after: "zero", limit: 1 });
  assert.equal((await artifacts.next()).value?.id, "one");
  assert.equal(transport.calls.length, 3);
  assert.equal((await artifacts.next()).value?.id, "two");
  assert.equal((await artifacts.next()).done, true);
  assert.equal(transport.calls.length, 4);
  for (const [index, call] of transport.calls.slice(2).entries()) {
    const url = new URL(call.url);
    assert.equal(url.pathname, "/v1/sessions/s%2Fa/artifacts");
    assert.deepEqual(Object.fromEntries(url.searchParams), { after: index ? "one" : "zero", limit: "1" });
  }
});

test("aborting a collection iteration stops buffered items and propagates to fetch", async () => {
  const controller = new AbortController();
  const artifact = fixture.responses.artifact.data.artifact;
  const transport = scripted([jsonResponse(200, wire("artifacts", { artifacts: [artifact, artifact], next_cursor: "next" }))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  const items = client.iterArtifacts("s", { signal: controller.signal });
  assert.equal((await items.next()).value?.id, artifact.id);
  assert.equal(transport.calls[0].init.signal, controller.signal);
  controller.abort(new Error("cancel"));
  await assert.rejects(items.next(), controller.signal.reason);
  await assert.rejects(client.iterSessions({ signal: controller.signal }).next(), controller.signal.reason);
  assert.equal(transport.calls.length, 1);
});

test("repeated continuations fail before yielding the cyclic page", async () => {
  const transport = scripted(["b", "a"].map(token => jsonResponse(200, wire("sessions", { next_page_token: token }))));
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  const items = client.iterSessions({ pageToken: "a" });
  assert.equal((await items.next()).value?.id, fixture.ids.session);
  await assert.rejects(items.next(), error => error instanceof TransportError
    && error.requestId === new Headers(transport.calls[1].init.headers).get("x-request-id"));
  assert.equal(transport.calls.length, 2);
});

test("only idle event pages may keep the same cursor", async () => {
  for (const cursor of [null, "old"]) {
    const transport = scripted([
      jsonResponse(200, wire("event_page", { events: [], next_cursor: cursor })),
      jsonResponse(200, wire("event_page", { next_cursor: cursor })),
    ]);
    const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, sleep: async () => {} });
    const items = client.resumeEvents({ cursor: "old", maxPolls: 2 });
    await assert.rejects(items.next(), error => error instanceof TransportError
      && error.requestId === new Headers(transport.calls[1].init.headers).get("x-request-id"));
    assert.equal(transport.calls.length, 2);
  }
});

test("retries artifact listing as a read while preserving pagination and request identity", async () => {
  const page: ArtifactListPage = { artifacts: [], next_cursor: null };
  const transport = scripted([new Error("reset"), jsonResponse(200, { data: page, trace_id: "trace-list" })]);
  const client = new BrowserdClient({
    baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 1, sleep: async () => {},
  });
  assert.deepEqual(await client.listArtifacts("ses-1", { after: "art-1", limit: 1, requestId: "req-list" }), { ...page, trace_id: "trace-list" });
  assert.equal(transport.calls.length, 2);
  assert.equal(transport.calls[0]!.url, transport.calls[1]!.url);
  for (const call of transport.calls) {
    assert.equal(new Headers(call.init.headers).get("x-request-id"), "req-list");
    assert.equal(new Headers(call.init.headers).get("idempotency-key"), null);
  }
});

test("returns OUTCOME_UNKNOWN as a terminal value and never replays it", async () => {
  const transport = scripted([jsonResponse(200, wire("action_unknown", { action_id: "act-1" }, "trace-3"))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 3 });
  const result = await client.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "click" } });
  assert.equal(result.status, "outcome_unknown");
  assert.equal(result.action_id, "act-1");
  assert.equal(client.isOutcomeUnknown(result), true);
  assert.equal(transport.calls.length, 1);
});

test("retries reads and explicitly pre-dispatch errors, retaining one idempotency key", async () => {
  const read = scripted([jsonResponse(503, { error: { code: "worker_unavailable", message: "retry", retryable: true, details: {}, trace_id: "t1" } }), jsonResponse(200, wire("session", { id: "ses-1" }))]);
  const readClient = new BrowserdClient({ baseUrl: "https://api.example", fetch: read.fetch, maxRetries: 1, sleep: async () => {} });
  assert.equal((await readClient.getSession("ses-1")).id, "ses-1");
  assert.equal(read.calls.length, 2);

  const action = scripted([jsonResponse(503, { error: { code: "action_admission_timeout", message: "not dispatched", retryable: true, details: {}, trace_id: "t2" } }), jsonResponse(202, wire("action_queued", { action_id: "act-1" }))]);
  const actionClient = new BrowserdClient({ baseUrl: "https://api.example", fetch: action.fetch, maxRetries: 1, sleep: async () => {} });
  await actionClient.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "screenshot" } });
  assert.equal(action.calls.length, 2);
  const keys = action.calls.map((call) => new Headers(call.init.headers).get("idempotency-key"));
  assert.ok(keys[0]);
  assert.equal(keys[0], keys[1]);
});

test("does not classify status-only routing failures as pre-dispatch", async () => {
  const transport = scripted([
    jsonResponse(503, {
      error: {
        code: "worker_unavailable",
        message: "query action status",
        retryable: true,
        details: {},
        trace_id: "t-status",
      },
    }),
    jsonResponse(200, { action_id: "act-2", status: "succeeded" }),
  ]);
  const client = new BrowserdClient({
    baseUrl: "https://api.example",
    fetch: transport.fetch,
    maxRetries: 2,
    sleep: async () => {},
  });
  await assert.rejects(
    client.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "click" } }),
    (error: unknown) => error instanceof BrowserdError && error.code === "worker_unavailable",
  );
  assert.equal(transport.calls.length, 1);
});

test("unrecognized write errors preserve dispatch identity", async () => {
  const replies = [
    new Response(null, { status: 504 }),
    jsonResponse(502, { message: "upstream unavailable" }),
    jsonResponse(503, { error: { code: "queue_timeout", retryable: true } }),
  ];
  for (const reply of replies) {
    const transport = scripted([reply, jsonResponse(202, wire("action_queued"))]);
    const client = new BrowserdClient({
      baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 1, sleep: async () => {},
    });
    await assert.rejects(client.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "click" } }), (error) => {
      assert.ok(error instanceof DispatchUncertainError);
      const headers = new Headers(transport.calls[0].init.headers);
      assert.equal(error.requestId, headers.get("x-request-id"));
      assert.equal(error.idempotencyKey, headers.get("idempotency-key"));
      return true;
    });
    assert.equal(transport.calls.length, 1);
  }
});

test("reports an undecodable mutating response as dispatch uncertainty", async () => {
  const transport = scripted([new Response("not-json", { status: 200 })]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  await assert.rejects(
    client.createAction("ses-1", { page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 30_000, action: { type: "click" } }, { requestId: "req-bad" }),
    (error: unknown) => error instanceof DispatchUncertainError && error.requestId === "req-bad",
  );
  assert.equal(transport.calls.length, 1);
});

test("operation polling retries when the connection closes during the response body", async () => {
  const body = JSON.stringify(wire("operation_succeeded", { id: "op-1" }));
  const requests: Array<string | string[] | undefined> = [];
  const server = createServer((req, res) => {
    requests.push(req.headers["x-request-id"]);
    res.writeHead(200, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
      connection: "close",
    }).end(requests.length === 1 ? "{" : body);
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address === "object");
    const client = new BrowserdClient({ baseUrl: `http://127.0.0.1:${address.port}`, maxRetries: 1, retryBaseMs: 0 });
    assert.equal((await client.waitForOperation("op-1", { maxPolls: 1 })).state, "succeeded");
    assert.equal(typeof requests[0], "string");
    assert.deepEqual(requests, [requests[0], requests[0]]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("a complete but malformed read response is not retried", async () => {
  const transport = scripted([new Response("{"), jsonResponse(200, wire("operation_succeeded"))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 1 });
  await assert.rejects(client.getOperation("op-1"), TransportError);
  assert.equal(transport.calls.length, 1);
});

test("polls operations to a terminal state and resumes event cursor", async () => {
  const operation = scripted([
    jsonResponse(200, wire("operation_queued", { id: "op-1", state: "creating" })),
    jsonResponse(200, wire("operation_succeeded", { id: "op-1" })),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: operation.fetch, sleep: async () => {} });
  assert.equal((await client.waitForOperation("op-1", { intervalMs: 0, maxPolls: 2 })).state, "succeeded");

  const events = scripted([
    jsonResponse(200, wire("event_page", { events: [{ ...fixture.responses.event_page.data.events[0], event_id: "ev-1" }], next_cursor: "cur-2" })),
    jsonResponse(200, wire("event_page", { events: [{ ...fixture.responses.event_page.data.events[0], event_id: "ev-2", kind: "action.state_changed" }], next_cursor: "cur-3" })),
  ]);
  const eventClient = new BrowserdClient({ baseUrl: "https://api.example", fetch: events.fetch, sleep: async () => {} });
  const received = [];
  for await (const event of eventClient.resumeEvents({ cursor: "cur-1", intervalMs: 0, maxPolls: 2 })) received.push(event.event_id);
  assert.deepEqual(received, ["ev-1", "ev-2"]);
  assert.equal(new URL(events.calls[1]!.url).searchParams.get("cursor"), "cur-2");
});

test("cancelling a pending poll aborts its fetch without another request", async () => {
  for (const kind of ["operation", "action", "events"]) {
    const controller = new AbortController();
    let calls = 0;
    let notify!: (signal: RequestInit["signal"]) => void;
    const started = new Promise<RequestInit["signal"]>(resolve => { notify = resolve; });
    const client = new BrowserdClient({
      baseUrl: "https://api.example",
      fetch: async (_url, init) => {
        calls++;
        notify(init?.signal);
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
        });
      },
    });
    const options = { signal: controller.signal };
    const result = kind === "events" ? client.resumeEvents(options).next()
      : kind === "operation" ? client.waitForOperation("op", options)
      : client.waitForAction("s", "a", options);
    assert.equal(await started, controller.signal);
    const reason = new Error("caller stopped polling");
    controller.abort(reason);
    if (kind === "events") assert.deepEqual(await result, { done: true, value: undefined });
    else await assert.rejects(result, error => error === reason);
    assert.equal(calls, 1);
  }
});

test("cancellation interrupts both the poll interval and read retry backoff", async () => {
  const replies = [
    jsonResponse(200, wire("operation_queued")),
    new Error("temporarily disconnected"),
    jsonResponse(503, { error: { code: "worker_unavailable", message: "busy", retryable: true } }),
  ];
  for (const reply of replies) {
    const controller = new AbortController();
    const transport = scripted([reply]);
    let notify!: () => void;
    const started = new Promise<void>(resolve => { notify = resolve; });
    let release!: () => void;
    const client = new BrowserdClient({
      baseUrl: "https://api.example", fetch: transport.fetch, maxRetries: 1,
      sleep: () => new Promise(resolve => { release = resolve; notify(); }),
    });
    const result = client.waitForOperation("op", { signal: controller.signal });
    await started;
    const reason = new Error("stop waiting");
    controller.abort(reason);
    try {
      const observed = await Promise.race([
        result.catch(error => error), new Promise(resolve => setImmediate(() => resolve("pending"))),
      ]);
      assert.equal(observed, reason);
      assert.equal(getEventListeners(controller.signal, "abort").length, 0);
    } finally {
      release();
      await result.catch(() => {});
    }
    assert.equal(transport.calls.length, 1);
  }
});

test("aborting event iteration discards the rest of a buffered page", async () => {
  const controller = new AbortController();
  const first = fixture.responses.event_page.data.events[0];
  const transport = scripted([jsonResponse(200, wire("event_page", { events: [first, first] }))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  const events = client.resumeEvents({ signal: controller.signal, maxPolls: 1 });
  assert.equal((await events.next()).value?.event_id, first.event_id);
  controller.abort();
  assert.deepEqual(await events.next(), { done: true, value: undefined });
  assert.equal(transport.calls.length, 1);
});

test("event resume surfaces retention gaps instead of silently skipping state", async () => {
  const events = scripted([jsonResponse(200, wire("event_gap", { next_cursor: "cur-latest" }))]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: events.fetch });
  await assert.rejects(async () => {
    for await (const _event of client.resumeEvents({ cursor: "cur-expired", maxPolls: 1 })) {
      // No event should be emitted across an explicit retention gap.
    }
  }, (error: unknown) => error instanceof EventGapError && error.latestCursor === "cur-latest");
});

test("webhook mutations preserve revisions and only PUT receives a signing secret", async () => {
  const data = {
    id: "test", url: "https://example.test/", revision: 1, status: "active", failure_count: 0, cursor: 0,
    suspension_reason: null, gap_observation: null, signing_key_id: "key",
    created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  };
  const envelope = { data, trace_id: "test" };
  const registered = { ...envelope, data: { ...data, signing_secret: "test-only" } };
  const transport = scripted([envelope, registered, envelope, envelope, registered, envelope].map((wire) => jsonResponse(200, wire)));
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  assert.equal((await client.getWebhookEndpoint()).revision, 1);
  assert.ok((await client.putWebhookEndpoint({ url: data.url })).signing_secret);
  const resume = { expected_revision: 1, mode: { type: "continue" as const } };
  await client.resumeWebhookEndpoint(resume);
  await client.deleteWebhookEndpoint({ expected_revision: 2 });
  assert.deepEqual(transport.calls.map(({ init }) => init.method), ["GET", "PUT", "POST", "DELETE"]);
  assert.ok(transport.calls[2].url.endsWith("/v1/webhook-endpoint/resume"));
  assert.deepEqual(JSON.parse(String(transport.calls[2].init.body)), resume);
  assert.deepEqual(JSON.parse(String(transport.calls[3].init.body)), { expected_revision: 2 });
  const keys = transport.calls.slice(1).map(({ init }) => new Headers(init.headers).get("idempotency-key"));
  assert.ok(keys.every(Boolean));
  assert.equal(new Set(keys).size, 3);
  await assert.rejects(client.getWebhookEndpoint(), TransportError);
  await assert.rejects(client.putWebhookEndpoint({ url: data.url }), DispatchUncertainError);
});

test("acceptance timeouts return the original key without automatic resubmission", async () => {
  const transport = scripted([jsonResponse(503, { error: {
    code: "worker_unavailable", message: "request failed", retryable: false,
    details: { reason: "action_acceptance_unknown" }, trace_id: "trace",
  } })]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  await assert.rejects(client.createAction("ses", {
    page_id: "page-1", if_session_incarnation: 1, execution_timeout_ms: 1000,
    action: { type: "click", node_ref: "node" },
  }, { waitMs: 0 }), (error) => {
    assert.ok(error instanceof DispatchUncertainError);
    assert.equal(error.idempotencyKey, new Headers(transport.calls[0].init.headers).get("idempotency-key"));
    return true;
  });
  assert.equal(transport.calls.length, 1);
});

test("action responses retain optional JSON results and failure reasons", async () => {
  const results: JsonValue[] = [{ url: "https://example.test/here" }, [1, "x"], false, 0, null];
  const transport = scripted([
    ...results.map(result => jsonResponse(200, wire("action_queued", { status: "succeeded", result }))),
    jsonResponse(200, wire("action_queued", { status: "succeeded" })),
    jsonResponse(200, wire("action_queued", { status: "failed_known" })),
    jsonResponse(200, wire("action_queued", { status: "failed_known", reason: "not_dispatched" })),
    jsonResponse(200, wire("action_unknown")),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  for (const expected of results) {
    const action = await client.waitForAction("s", "a", { maxPolls: 1 });
    const result: JsonValue | undefined = action.result;
    assert.deepEqual(result, expected);
  }
  assert.equal(Object.hasOwn(await client.getAction("s", "a"), "result"), false);
  assert.equal(Object.hasOwn(await client.getAction("s", "a"), "reason"), false);
  const reason: string | undefined = (await client.getAction("s", "a")).reason;
  assert.equal(reason, "not_dispatched");
  assert.equal((await client.getAction("s", "a")).reason, "ambiguous_transport_loss");
});

test("malformed action details stop polling and preserve dispatch identity", async () => {
  for (const fields of [
    { status: "queued", result: null },
    { status: "failed_known", reason: 1 },
    { status: "outcome_unknown", retryable: false, reason: "" },
    { status: "succeeded", reason: "not_dispatched" },
    { status: "succeeded", retryable: true },
  ]) {
    const invalid = wire("action_queued", fields);
    const transport = scripted([jsonResponse(200, invalid), jsonResponse(200, invalid)]);
    const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch, sleep: async () => {} });
    await assert.rejects(client.waitForAction("s", "a", { maxPolls: 2 }), TransportError);
    await assert.rejects(client.createAction("s", {
      page_id: "p", if_session_incarnation: 1, execution_timeout_ms: 1000, action: { type: "get_url" },
    }, { idempotencyKey: "original" }), error => error instanceof DispatchUncertainError && error.idempotencyKey === "original");
    assert.equal(transport.calls.length, 2);
  }
});

test("polling exposes reconciliation state without changing the original outcome", async () => {
  const transport = scripted([
    jsonResponse(200, wire("session", { reconciliation_action_id: "action-1" })),
    jsonResponse(200, wire("action_unknown", { resolution: "confirmed_executed", resolved_at_millis: 1234 })),
    jsonResponse(200, wire("action_unknown", { resolution: "confirmed_executed" })),
  ]);
  const client = new BrowserdClient({ baseUrl: "https://api.example", fetch: transport.fetch });
  assert.equal((await client.getSession("s")).reconciliation_action_id, "action-1");
  const result = await client.getAction("s", "action-1");
  assert.equal(result.status, "outcome_unknown");
  assert.equal(result.resolution, "confirmed_executed");
  assert.equal(result.resolved_at_millis, 1234);
  await assert.rejects(client.getAction("s", "action-1"), TransportError);
});
