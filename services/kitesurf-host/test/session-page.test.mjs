import assert from "node:assert/strict";
import test from "node:test";
import { sessionPage } from "../session-page.mjs";

function session() {
  const target = { type: "page", url: "about:blank", sessions: new Set(["attached"]), loaderId: "initial",
    frameId: "frame", viewportWidth: 1024, viewportHeight: 768,
    frames: new Map(), navigationHistoryIndex: 0, nextNavigationHistoryId: 2, navigateGeneration: 0 };
  const ctx = { browser: { targets: new Map([["target", target]]) } };
  const scope = { leaseId: "public-id", generation: "2", instanceId: "instance", id: "private-key" };
  let active = true;
  const calls = [];
  const view = () => { const generation = target.navigateGeneration; return { isLive: () => true, pin: () => ({
    isLive: () => target.navigateGeneration === generation, call: { getPageState: async () => ({ href: target.url, title: "Example" }) },
  }) }; };
  const run = sessionPage(view, async (_, request) => {
    calls.push(request);
    target.url = request.params.url ?? target.url;
    const loaderId = "document-" + ++target.navigateGeneration;
    target.loaderId = loaderId;
    target.nextNavigationHistoryId++;
    target.frames.set("frame", { loaderId, lifecycle: "load" });
    return { loaderId, frameId: "frame" };
  }, () => scope, async () => active);
  return { calls, target, revoke: () => { active = false; },
    call: (method, params, sessionId = "attached") => run(ctx, { method: "Kitesurf." + method + "BrowserdPage",
      id: 1, sessionId, params: { targetId: "target", ...params } }) };
}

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

test("wheel success requires observable motion even when a delta is clamped", async () => {
  const { documentCommand } = await import("../session-dom.mjs");
  let scrollX = 0;
  let scrollY = 90;
  const pin = { target: { targetId: "target" }, epoch: 2, page: { call: { layoutMetrics: async () =>
    ({ scrollX, scrollY, viewportWidth: 100, viewportHeight: 100, contentWidth: 200, contentHeight: 200 }) } } };
  let dispatches = 0;
  const wheel = (deltaX, deltaY, effect) => documentCommand({}, { method: "Kitesurf.actBrowserdPage",
    params: { action: "scroll", deltaX, deltaY } }, pin, () => true, undefined, async (_, request, expected) => {
    dispatches++;
    assert.deepEqual(expected, { targetId: "target", generation: 1 });
    assert.equal(request.params.type, "mouseWheel");
    effect();
    return {}; // The pinned engine also returns this when forwarding fails.
  });
  assert.deepEqual(await wheel(0, 50, () => { scrollY = 100; }), { ok: true });
  await assert.rejects(wheel(0, 50, () => {}), /scroll outcome unconfirmed/);
  assert.deepEqual(await wheel(20, 50, () => { scrollX = 20; }), { ok: true });
  assert.equal(dispatches, 3);
});
