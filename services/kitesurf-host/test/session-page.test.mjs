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
