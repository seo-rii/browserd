import assert from "node:assert/strict";
import test from "node:test";
import { fixtureReader, READ_FIXTURE } from "../read-fixture.mjs";

function setup(ready) {
  const lease = { id: "private-egress-credential", leaseId: "unprivileged-lease-id", generation: "9", instanceId: "host", expiresAt: Date.now() + 60_000 };
  const target = { type: "page", sessions: new Set(["attached"]), loaderId: "initial", url: READ_FIXTURE,
    navigateGeneration: 7, nextNavigationHistoryId: 4, navigationHistoryIndex: 2 };
  const page = { isLive: () => true, call: { getPageState: async () => ({ href: READ_FIXTURE, title: "fixture" }) } };
  const ctx = { browser: { targets: new Map([["target", target]]) } };
  let active = true;
  const reader = fixtureReader(() => ({ isLive: () => !ready, ready, pin: () => page }), () => lease, "engine", "profile", async scope => { if (!active) throw new Error(scope.id); return true; });
  const request = (method, params = {}, sessionId = "attached") => reader(ctx, {
    method: "Kitesurf." + method + "BrowserdFixture", sessionId, params: { targetId: "target", loaderId: "initial", ...params },
  });
  return { target, page, lease, ctx, request, revoke: () => { active = false; } };
}

test("reads stay on the admitted session and the first loader even after replacement at the same URL", async () => {
  const { target, page, request } = setup();
  await assert.rejects(request("inspect", {}, "another-page"));
  const { result: { token } } = await request("inspect");
  await assert.rejects(request("read", { token: "other", field: "url" }));
  await assert.rejects(request("read", { token, field: "evaluate" }));
  assert.equal((await request("read", { token, field: "title" })).result.title, "fixture");
  page.call.getPageState = async () => {
    target.loaderId = "replacement";
    return { href: READ_FIXTURE, title: "replacement document" };
  };
  await assert.rejects(request("read", { token, field: "title" }));
  await assert.rejects(request("inspect", { loaderId: "replacement" }));
});

test("a dead generation, a changed history revision or expired lease cannot release data", async () => {
  for (const retire of [
    ({ page }) => { page.isLive = () => false; },
    ({ target }) => { target.nextNavigationHistoryId++; },
    ({ lease }) => { lease.expiresAt = 0; },
    ({ ctx }) => { ctx.browser.targets.delete("target"); },
    ({ revoke }) => { revoke(); },
  ]) {
    const s = setup();
    const { result: { token } } = await s.request("inspect");
    s.page.call.getPageState = async () => {
      retire(s);
      return { href: READ_FIXTURE, title: "retired" };
    };
    await assert.rejects(s.request("read", { token, field: "title" }));
  }
});

test("fixture reads and inspections honor connection and navigation transitions", async () => {
  for (const transition of [
    ({ ctx }) => { ctx.browser.wsClosing = true; },
    ({ target }) => { target.pendingNavAbort = new AbortController(); },
    ({ target }) => { target.installingDocument = new AbortController(); },
    ({ target }) => { target.blankReady = Promise.resolve(); },
  ]) {
    const starting = setup();
    transition(starting);
    await assert.rejects(starting.request("inspect"), /fixture document unavailable/);

    const s = setup();
    const { result: { token } } = await s.request("inspect");
    s.page.call.getPageState = async () => {
      transition(s);
      return { href: READ_FIXTURE, title: "fixture" };
    };
    await assert.rejects(s.request("read", { token, field: "title" }));
    await assert.rejects(s.request("inspect"));
  }
});

test("a lease revoked during first document initialization cannot issue a fixture pin", async () => {
  const s = setup(async () => { s.revoke(); });
  await assert.rejects(s.request("inspect"), /fixture lease revoked or unavailable/);
});

test("a navigation ending without a replacement restores the original fixture pin", async () => {
  const s = setup();
  const { result: { token } } = await s.request("inspect");
  s.target.pendingNavAbort = new AbortController();
  await assert.rejects(s.request("read", { token, field: "title" }));
  s.target.pendingNavAbort = null;
  assert.equal((await s.request("inspect")).result.token, token);
  assert.equal((await s.request("read", { token, field: "title" })).result.title, "fixture");
});

test("document HTML is bounded and short streams produce no result", async () => {
  for (const size of [3, 100_000]) {
    const s = setup();
    const { result: { token } } = await s.request("inspect");
    s.page.call.querySelector = async ({ selector }) => { assert.equal(selector, "html"); return { nodeId: 42 }; };
    s.page.call.getOuterHTML = async ({ nodeId }) => {
      assert.equal(nodeId, 42);
      return { byteLength: size, outerHTMLUtf8: new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array([1])); controller.close(); } }) };
    };
    await assert.rejects(s.request("read", { token, field: "html" }));
  }
});


test("CDP exposes only the public resource id and redacts status-service failures", async () => {
  const s = setup();
  const inspected = await s.request("inspect");
  assert.equal(inspected.result.leaseId, s.lease.leaseId);
  assert.ok(!JSON.stringify(inspected).includes(s.lease.id));
  const read = await s.request("read", { token: inspected.result.token, field: "title" });
  assert.ok(!JSON.stringify(read).includes(s.lease.id));
  s.revoke();
  await assert.rejects(s.request("inspect"), e => !e.message.includes(s.lease.id));
  for (const publicId of [undefined, s.lease.id, "", "invalid/identifier"]) {
    const bad = setup();
    bad.lease.leaseId = publicId;
    await assert.rejects(bad.request("inspect"), e => !e.message.includes(bad.lease.id));
  }
});
