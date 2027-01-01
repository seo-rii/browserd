import assert from "node:assert/strict";
import test from "node:test";
import { sessionPage } from "../session-page.mjs";

function session({ onPageState, onActive, onNavigate, onDispatch, node } = {}) {
  const target = { type: "page", url: "about:blank", sessions: new Set(["attached"]), loaderId: "initial",
    frameId: "frame", viewportWidth: 1024, viewportHeight: 768,
    frames: new Map(), navigationHistoryIndex: 0, nextNavigationHistoryId: 2, navigateGeneration: 0 };
  const ctx = { browser: { targets: new Map([["target", target]]) } };
  const scope = { leaseId: "public-id", generation: "2", instanceId: "instance", id: "private-key" };
  let active = true;
  const calls = [];
  const view = () => { const generation = target.navigateGeneration; return { isLive: () => true, ready: () => target.blankReady, pin: () => ({
    isLive: () => target.navigateGeneration === generation, tryCall: { getRect: async () => null },
    call: { nodeAncestors: async () => ({ ancestorIds: [1] }), describeNode: async () => ({ node }), getPageState: async () => {
      const state = { href: target.url, title: "Example" };
      onPageState?.(state);
      return state;
    } },
  }) }; };
  const run = sessionPage(view, async (_, request) => {
    calls.push(request);
    onDispatch?.();
    target.url = request.params.url ?? target.url;
    const loaderId = "document-" + ++target.navigateGeneration;
    target.loaderId = loaderId;
    target.nextNavigationHistoryId++;
    target.frames.set("frame", { loaderId, lifecycle: "load" });
    onNavigate?.(target);
    return { loaderId, frameId: "frame" };
  }, () => scope, async () => { onActive?.(); return active; }, async () => ({
    root: { nodeId: 1, nodeType: 9, children: [node] },
    nodes: [{ backendDOMNodeId: node.backendNodeId, role: { value: "link" } }],
  }));
  return { calls, target, inspectNode: token => run(ctx, { method: "Kitesurf.inspectBrowserdNode",
    id: 2, sessionId: "attached", params: { targetId: "target", token, nodeId: node.backendNodeId } }),
    readAttribute: token => run(ctx, { method: "Kitesurf.readBrowserdNode", id: 3, sessionId: "attached",
      params: { targetId: "target", token, nodeId: node.backendNodeId, field: "attribute", name: "data-value" } }),
    browser: ctx.browser, revoke: () => { active = false; },
    call: (method, params, sessionId = "attached") => run(ctx, { method: "Kitesurf." + method + "BrowserdPage",
      id: 1, sessionId, params: { targetId: "target", ...params } }) };
}

test("initial inspection waits for blank setup and refuses a retained failure gate", async () => {
  let reads = 0;
  const { call, target } = session({ onPageState: () => { reads++; } });
  let finish;
  target.blankReady = new Promise(resolve => { finish = resolve; });
  const pending = call("inspect");
  // The engine clears its own gate only after the isolate and its bindings are ready.
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(reads, 0);
  target.blankReady = null;
  finish();
  const { result: blank } = await pending;
  assert.equal(blank.url, "about:blank");
  assert.equal(reads, 1);

  target.blankReady = Promise.resolve();
  await assert.rejects(call("inspect"));
  await assert.rejects(call("read", { token: blank.token, field: "title" }));
  assert.equal(reads, 1);
});

test("approved session navigates from blank, repins real documents, and fences reloads and reads", async () => {
  const { call, calls, revoke } = session();
  const first = (await call("inspect")).result;
  assert.equal(first.url, "about:blank");
  assert.equal(first.viewportWidth, 1024);
  assert.equal((await call("inspect")).result.token, first.token);
  assert.deepEqual((await call("navigate", { token: first.token, url: "https://www.example.com/reader", waitUntil: "domcontentloaded" })).result, { ok: true });
  await assert.rejects(call("navigate", { token: first.token, url: "https://www.example.com/replayed" }));
  const next = (await call("inspect")).result;
  assert.notEqual(next.token, first.token);
  assert.equal((await call("read", { token: next.token, field: "url" })).result.url, "https://www.example.com/reader");
  await assert.rejects(call("read", { token: next.token, field: "title" }, "another-session"));
  await assert.rejects(call("navigate", { token: next.token, url: "file:///fake" }));
  assert.deepEqual((await call("reload", { token: next.token })).result, { ok: true });
  assert.equal(calls[1].params.loaderId, "document-1");
  await assert.rejects(call("read", { token: next.token, field: "title" }));
  revoke();
  await assert.rejects(call("inspect"));
  assert.equal(calls.length, 2);
});

test("a failed navigation spends its token but keeps nodes on the unchanged document", async () => {
  for (const method of ["navigate", "reload"]) {
    let fail = true;
    const { call, calls, inspectNode } = session({
      node: { nodeType: 1, backendNodeId: 3, localName: "a" },
      onDispatch() { if (fail) throw new Error("request failed"); },
    });
    const { token } = (await call("inspect")).result;
    await call("snapshot", { token });
    const url = "https://example.org/";
    await assert.rejects(call(method, { token, url }), /request failed/);
    await assert.rejects(call(method, { token, url }), /stale/);
    assert.equal(calls.length, 1);
    const next = (await call("inspect")).result.token;
    assert.notEqual(next, token);
    await assert.rejects(inspectNode(token), /stale/);
    assert.equal((await inspectNode(next)).result.role, "a");

    fail = false;
    await call(method, { token: next, url });
    const replacement = (await call("inspect")).result.token;
    await assert.rejects(inspectNode(replacement), /unknown browserd node/);
  }
});

test("an in-flight same-URL reload cannot bind the old document to the new loader", async () => {
  const { call, target } = session();
  const blank = (await call("inspect")).result;
  await call("navigate", { token: blank.token, url: "https://example.com/article" });
  const first = (await call("inspect")).result;

  target.pendingNavAbort = new AbortController();
  await assert.rejects(call("inspect"));
  await assert.rejects(call("read", { token: first.token, field: "title" }));

  target.loaderId = "reload";
  target.navigateGeneration++;
  target.installingDocument = target.pendingNavAbort;
  target.pendingNavAbort = null;
  await assert.rejects(call("inspect"));
  target.installingDocument = null;
  const next = (await call("inspect")).result;
  assert.equal(next.url, first.url);
  assert.notEqual(next.token, first.token);
  assert.equal(next.epoch, first.epoch + 1);
  assert.equal((await call("read", { token: next.token, field: "title" })).result.title, "Example");
});

test("page and node reads enforce the serialized byte budget without dropping the pin", async () => {
  const node = { nodeType: 1, backendNodeId: 3, localName: "a", attributes: ["data-value", ""] };
  let title;
  const { call, readAttribute } = session({ node, onPageState(state) { state.title = title; } });
  const { token } = (await call("inspect")).result;
  await call("snapshot", { token });
  // Both JSON keys have five characters. Include both the envelope and JSON escaping.
  for (const text of ["a".repeat(65_524), "가".repeat(21_841) + "x", '"'.repeat(32_762)]) {
    assert.equal(Buffer.byteLength(JSON.stringify({ title: text })), 65_536);
    title = node.attributes[1] = text + "a";
    assert.equal((await call("read", { token, field: "title" })).result.tooLarge, true);
    assert.equal((await readAttribute(token)).result.tooLarge, true);
    title = node.attributes[1] = text;
    assert.equal((await call("read", { token, field: "title" })).result.title, text);
    assert.equal((await readAttribute(token)).result.value, text);
  }
  node.attributes = [];
  assert.deepEqual((await readAttribute(token)).result, { value: null });
});

test("a read is discarded if the connection starts closing before its reply", async () => {
  let closing = false;
  const { call, browser } = session({ onPageState: () => { if (closing) browser.wsClosing = true; } });
  const pin = (await call("inspect")).result;
  closing = true;
  await assert.rejects(call("read", { token: pin.token, field: "title" }));
  await assert.rejects(call("inspect"));
});

test("navigation cannot report success after its connection closes during the final lease check", async () => {
  const { call, calls, browser } = session({ onActive: () => { if (calls.length) browser.wsClosing = true; } });
  const pin = (await call("inspect")).result;
  await assert.rejects(call("navigate", { token: pin.token, url: "https://example.com/article" }));
  assert.equal(calls.length, 1);
});

test("only connected nodes from this document can yield stamped element handles", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const target = { frameId: "main" };
  let connected = true;
  const node = { nodeType: 1, backendNodeId: 2, localName: "input", attributes: ["aria-label", "Email"] };
  const pin = { target, page: { call: {
    nodeAncestors: async () => ({ ancestorIds: connected ? [1] : [] }),
    describeNode: async () => ({ node }),
    resolveNode: async () => ({ object: { subtype: "node", objectId: "ps:current:23" } }),
  }, tryCall: { getRect: async () => ({ rect: { x: 1, y: 2, width: 40, height: 12 } }) } } };
  const tree = { root: { nodeId: 1, nodeType: 9, children: [node], contentDocument: { nodeId: 9, nodeType: 1 } },
    nodes: [2, 9].map(id => ({ backendDOMNodeId: id, role: { value: "textbox" }, name: { value: "Email" } })) };
  const run = (method, params = {}) => documentCommand({}, { method: "Kitesurf." + method, params }, pin,
    () => true, async () => tree);
  const { nodes, total } = await run("snapshotBrowserdPage");
  assert.equal(total, 1);
  assert.deepEqual(nodes[0], { nodeId: 2, role: "textbox", name: "Email", states: [],
    bounds: { x: 1, y: 2, width: 40, height: 12 } });
  await assert.rejects(run("inspectBrowserdNode", { nodeId: 9 }));
  assert.deepEqual(await run("inspectBrowserdNode", { nodeId: 2 }), { role: "input", name: "Email" });
  assert.deepEqual(await run("resolveBrowserdNode", { nodeId: 2 }), { objectId: "ps:current:23" });
  connected = false;
  await assert.rejects(run("resolveBrowserdNode", { nodeId: 2 }));
});

test("checked and pressed controls expose the true AX tristate in snapshots", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const controls = [
    ["checkbox", "checked", "true"], ["radio", "checked", "false"],
    ["button", "pressed", "true"], ["checkbox", "checked", "mixed"],
  ];
  const children = controls.map((_, i) => ({ nodeType: 1, nodeId: i + 2 }));
  const tree = { root: { nodeId: 1, children }, nodes: controls.map(([role, name, value], i) => ({
    role: { value: role }, backendDOMNodeId: children[i].nodeId, properties: [
      { name: "focusable", value: { type: "booleanOrUndefined", value: true } },
      { name, value: { type: "tristate", value } },
      { name: "autocomplete", value: { type: "token", value: "true" } },
    ],
  })) };
  const pin = { target: { frameId: "main" }, page: { tryCall: { getRect: async () => null } } };
  const { nodes } = await documentCommand({}, { method: "Kitesurf.snapshotBrowserdPage" },
    pin, () => true, async () => tree);
  assert.deepEqual(nodes.map(node => node.states), [
    ["focusable", "checked"], ["focusable"], ["focusable", "pressed"], ["focusable"],
  ]);
});

test("nodes in the current snapshot stay usable when old snapshots fill the registry", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const element = nodeId => ({ nodeType: 1, nodeId, backendNodeId: nodeId, localName: "button" });
  const pin = { target: { frameId: "main" }, page: {
    tryCall: { getRect: async () => ({}) },
    call: {
      nodeAncestors: async () => ({ ancestorIds: [1] }),
      describeNode: async ({ nodeId }) => ({ node: element(nodeId) }),
    },
  } };
  let nextId = 3;
  const buildTree = async () => {
    const children = [element(2), ...Array.from({ length: 2999 }, () => element(nextId++))];
    return {
      root: { nodeId: 1, children },
      nodes: children.map(node => ({ backendDOMNodeId: node.nodeId, role: { value: "button" } })),
    };
  };
  const run = (method, params = {}) => documentCommand({}, { method: "Kitesurf." + method, params },
    pin, () => true, buildTree);
  for (let i = 0; i < 6; i++) {
    const { nodes } = await run("snapshotBrowserdPage");
    assert.equal(nodes[0].nodeId, 2);
  }
  assert.equal((await run("inspectBrowserdNode", { nodeId: 2 })).role, "button");
  assert.equal((await run("inspectBrowserdNode", { nodeId: nextId - 1 })).role, "button");
  await assert.rejects(run("inspectBrowserdNode", { nodeId: 3 }), /unknown browserd node/);
});

test("a wheel at a boundary succeeds only after delivery to the pinned document", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const pin = { target: { targetId: "target" }, epoch: 2 };
  let sends = 0;
  const wheel = delivered => documentCommand({}, { method: "Kitesurf.actBrowserdPage",
    sessionId: "session", params: { action: "scroll", deltaX: 0, deltaY: 50 } }, pin,
    () => true, undefined, async (_, request, expected, options) => {
      sends++;
      assert.deepEqual(expected, { targetId: "target", generation: 1 });
      assert.equal(request.sessionId, "session");
      assert.deepEqual(request.params, { type: "mouseWheel", x: 0, y: 0, deltaX: 0, deltaY: 50 });
      if (delivered) options.onWheelDispatched();
      return {};
    });
  assert.deepEqual(await wheel(true), { ok: true });
  await assert.rejects(wheel(false), /scroll outcome unconfirmed/);
  assert.equal(sends, 2);
});

test("a snapshot exceeding the JSON budget leaves its document usable", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const name = "\u0001".repeat(4096);
  const nodes = Array.from({ length: 500 }, (_, i) => ({ nodeId: i + 2, nodeType: 1 }));
  const tree = {
    root: { nodeId: 1, children: nodes },
    nodes: nodes.map(({ nodeId }) => ({
      backendDOMNodeId: nodeId, role: { value: "button" }, name: { value: name },
    })),
  };
  let rects = 0;
  const pin = { target: { frameId: "main" }, page: { tryCall: { getRect: async () => { rects++; } } } };
  const snapshot = () => documentCommand({}, { method: "Kitesurf.snapshotBrowserdPage" },
    pin, () => true, async () => tree);
  const oversized = await snapshot();
  // JSON escaping expands the 2 MiB of names to nearly 12 MiB on the wire.
  assert.equal(oversized.tooLarge, true);
  assert.equal(JSON.stringify(oversized), '{"tooLarge":true}');
  assert.equal(rects, 0);
  assert.equal(pin.issued, undefined);

  tree.nodes.length = 1;
  const next = await snapshot();
  assert.equal(next.total, 1);
  assert.equal(next.nodes[0].name, name);
  assert.equal(pin.issued.get(2), "button");
  assert.equal(rects, 1);
});

test("navigation and load spend one caller budget and an expired request is never replayed", async t => {
  let now = 100;
  t.mock.method(Date, "now", () => now);
  for (const timeoutMs of [15_000, 10_000]) {
    const { call, calls } = session({ onNavigate(target) {
      now += 7_000;
      const frame = target.frames.get("frame");
      frame.lifecycle = "dcl";
      queueMicrotask(() => { now += 5_000; frame.lifecycle = "load"; });
    } });
    const { token } = (await call("inspect")).result;
    const params = { token, timeoutMs, url: "https://example.com/" };
    if (timeoutMs === 15_000) assert.equal((await call("navigate", params)).result.ok, true);
    else await assert.rejects(call("navigate", params), /incomplete/);
    await assert.rejects(call("navigate", params));
    assert.equal(calls.length, 1);
    assert.notEqual((await call("inspect")).result.token, token);
  }
});

test("the session extension loads with only production manifest modules", async t => {
  const { copyFile, mkdtemp, readFile, rm } = await import("node:fs/promises");
  const { join, basename } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const root = new URL("../../../", import.meta.url);
  const { session_bundle } = JSON.parse(await readFile(new URL("scripts/kitesurf/runtime.json", root)));
  const directory = await mkdtemp(join(tmpdir(), "browserd-session-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  for (const path of session_bundle.modules) {
    assert(!path.includes("fixture"));
    await copyFile(new URL(path, root), join(directory, basename(path)));
  }
  const { pathToFileURL } = await import("node:url");
  const extension = await import(pathToFileURL(join(directory, "session-page.mjs")));
  assert.equal(typeof extension.sessionPage, "function");
});

test("hash and pushState repin reads without reviving references from a replaced document", async () => {
  const { call, target, inspectNode } = session({ node: { nodeType: 1, backendNodeId: 3, localName: "a" } });
  target.url = "https://example.org/";
  let { token } = (await call("inspect")).result;
  await call("snapshot", { token });
  for (const url of ["https://example.org/#hash", "https://example.org/pushed"]) {
    target.url = url;
    target.nextNavigationHistoryId++;
    const next = (await call("inspect")).result.token;
    await assert.rejects(inspectNode(token));
    assert.equal((await inspectNode(next)).result.role, "a");
    token = next;
  }
  target.loaderId = "replacement";
  target.navigateGeneration++;
  await assert.rejects(inspectNode((await call("inspect")).result.token));
});

test("snapshot bounds keep a bounded pipeline and preserve accessibility order", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  const ids = Array.from({ length: 100 }, (_, index) => 2 + index);
  const tree = { root: { nodeId: 1, children: ids.map(nodeId => ({ nodeId, nodeType: 1 })) },
    nodes: ids.map(backendDOMNodeId => ({ backendDOMNodeId, role: { value: "link" } })) };
  let active = 0, peak = 0, started = 0, resume;
  const first = new Promise(resolve => { resume = resolve; });
  const pin = { target: { frameId: "main" }, page: { tryCall: { getRect: async ({ nodeId }) => {
    peak = Math.max(peak, ++active);
    started++;
    if (nodeId === ids[0]) await first;
    else await Promise.resolve();
    active--;
    return { rect: { x: nodeId, y: 0, width: 1, height: 1 } };
  } } } };
  const pending = documentCommand({}, { method: "Kitesurf.snapshotBrowserdPage" }, pin, () => true, async () => tree);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(started, ids.length);
  assert.equal(peak, 16);
  resume();
  assert.deepEqual((await pending).nodes.map(node => node.bounds.x), ids);
});
