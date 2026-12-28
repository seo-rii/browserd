// BROWSERD_KITESURF_RUNTIME=/path/to/bundle node --test services/kitesurf-host/test/live-session.mjs
import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createConnection, createServer } from "node:net";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { ENGINE_REVISION, SESSION_PROFILE } from "../hooks.mjs";
import { withRuntime } from "./live-runtime.mjs";
import { connect, createPage } from "./qualify.mjs";

const onElement = await readFile(new URL("../../../crates/browserd-backend-kitesurf/src/on-element.js", import.meta.url), "utf8");

// Node's built-in WebSocket needs a TCP URL. Keep workerd on the same private
// Unix socket used by the Rust backend, forwarding only the local CDP stream.
async function withCdp({ socketPath, ticket, signal }, run) {
  const peers = new Set();
  const proxy = createServer(client => {
    const engine = createConnection(socketPath);
    for (const [socket, peer] of [[client, engine], [engine, client]]) {
      peers.add(socket);
      socket.on("error", () => peer.destroy());
      socket.on("close", () => { peers.delete(socket); peer.destroy(); });
    }
    client.pipe(engine).pipe(client);
  });
  try {
    proxy.listen(0, "127.0.0.1");
    await once(proxy, "listening");
    const { socket, cdp } = await connect(proxy.address().port, ticket, signal);
    try {
      await run(cdp, socket);
    } finally {
      socket.close();
    }
  } finally {
    proxy.close();
    for (const peer of peers) peer.destroy();
  }
}

function session(name, run) {
  test(name, () => withRuntime(fixture => withCdp(fixture, async (cdp, socket) => {
    const { targetId, sessionId } = await createPage(cdp);
    const command = (method, params) => cdp(method, params, sessionId);
    const inspect = () => command("Kitesurf.inspectBrowserdPage", { targetId });
    const call = (method, pin, params) => command("Kitesurf." + method, { targetId, token: pin.token, ...params });
    const navigate = (pin, path, waitUntil = "load") => call("navigateBrowserdPage", pin, {
      url: fixture.origin + path, waitUntil,
    });
    const open = async (path = "/form", waitUntil) => {
      assert.deepEqual(await navigate(await inspect(), path, waitUntil), { ok: true });
      const pin = await inspect();
      assert.equal(pin.url, fixture.origin + path);
      return pin;
    };
    const read = (pin, field) => call("readBrowserdPage", pin, { field });
    const snapshot = pin => call("snapshotBrowserdPage", pin);
    const attribute = (pin, nodeId, name = "data-value") => call("readBrowserdNode", pin, {
      nodeId, field: "attribute", name,
    });
    const evaluate = async expression => {
      const reply = await command("Runtime.evaluate", { expression, returnByValue: true });
      assert.ok(!reply.exceptionDetails, "fixture expression failed");
      return reply.result.value;
    };
    // Use the same renderer function, receiver and argument order as KitesurfPage.
    const action = async (pin, nodeId, method, value = null) => {
      const { objectId } = await call("resolveBrowserdNode", pin, { nodeId });
      try {
        const reply = await command("Runtime.callFunctionOn", {
          objectId, functionDeclaration: onElement, returnByValue: true,
          arguments: [method, pin.url, value].map(value => ({ value })),
        });
        assert.ok(!reply.exceptionDetails, "renderer action failed");
        return reply.result.value;
      } finally {
        await command("Runtime.releaseObject", { objectId });
      }
    };
    await run({ ...fixture, cdp, socket, targetId, inspect, call, navigate, open, command,
      read, snapshot, attribute, evaluate, action });
  })));
}

function named(snapshot, name) {
  const node = snapshot.nodes.find(node => node.name === name);
  assert.ok(node && node.nodeId > 0, "expected a reference for " + name);
  return node.nodeId;
}

session("blank page has a stable pin scoped to the admitted session", async ({ inspect, instanceId, read }) => {
  const pin = await inspect();
  assert.equal(pin.instance, instanceId);
  assert.equal(pin.leaseId, "session-lease");
  assert.equal(pin.generation, "1");
  assert.equal(pin.engine, ENGINE_REVISION);
  assert.equal(pin.profile, SESSION_PROFILE);
  assert.ok(pin.token && pin.frameId && pin.epoch > 0 && pin.revision > 0);
  assert.deepEqual(await read(pin, "url"), { url: "about:blank" });
  assert.deepEqual(await inspect(), pin);
});

session("a second attached session cannot reuse the first session's pin", async ({ cdp, targetId, inspect, read }) => {
  const pin = await inspect();
  const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
  await assert.rejects(cdp("Kitesurf.readBrowserdPage", { targetId, token: pin.token, field: "url" }, sessionId),
    /Kitesurf\.readBrowserdPage failed/);
  await assert.rejects(cdp("Kitesurf.inspectBrowserdPage", { targetId }, sessionId), /Kitesurf\.inspectBrowserdPage failed/);
  assert.deepEqual(await read(pin, "url"), { url: pin.url });
});

session("DOM readiness, title, document HTML and node metadata agree", async ({ open, read, snapshot, call, attribute }) => {
  const pin = await open("/form", "domcontentloaded");
  assert.deepEqual(await read(pin, "title"), { title: "Session fixture" });
  assert.match((await read(pin, "html")).html, /<main>/);
  const tree = await snapshot(pin);
  assert.equal(tree.total, tree.nodes.length);
  const nodeId = named(tree, "Save");
  assert.deepEqual(await call("inspectBrowserdNode", pin, { nodeId }), { role: "button", name: "Save" });
  assert.match((await call("readBrowserdNode", pin, { nodeId, field: "html" })).html, /^<button\b/);
  assert.deepEqual(await attribute(pin, nodeId, "data-absent"), { value: null });
  assert.deepEqual(await attribute(pin, nodeId), { value: "before" });
});

session("invalid navigation never dispatches or consumes the token", async ({ inspect, call, requests, navigate }) => {
  const pin = await inspect();
  for (const params of [
    { url: "file:///test" }, { url: "https://user@example.test/" },
    { url: "about:blank", timeoutMs: 0 }, { url: "about:blank", waitUntil: "idle" },
  ]) {
    await assert.rejects(call("navigateBrowserdPage", pin, params), /Kitesurf\.navigateBrowserdPage failed/);
  }
  assert.equal(requests.length, 0);
  assert.deepEqual(await inspect(), pin);
  assert.deepEqual(await navigate(pin, "/form"), { ok: true });
});

for (const method of ["navigateBrowserdPage", "reloadBrowserdPage"]) {
  session(method + " retires a token on 204 and preserves the committed node", async ({
    open, snapshot, call, origin, noContent, requests, inspect, attribute,
  }) => {
    const pin = await open();
    const id = named(await snapshot(pin), "Save");
    const reload = method === "reloadBrowserdPage";
    const url = reload ? pin.url : origin + "/empty";
    if (reload) noContent.add("/form");
    const attempts = () => requests.filter(req => req.url === url).length;
    const before = attempts();
    const dispatch = () => call(method, pin, reload ? {} : { url });
    const failure = new RegExp("Kitesurf\\." + method + " failed");
    await assert.rejects(dispatch(), failure);
    assert.equal(attempts(), before + 1);
    await assert.rejects(dispatch(), failure);
    assert.equal(attempts(), before + 1, "replayed navigation reached the broker");
    const next = await inspect();
    assert.notEqual(next.token, pin.token);
    assert.equal(next.url, pin.url);
    assert.equal(next.epoch, pin.epoch);
    assert.deepEqual(await attribute(next, id), { value: "before" });
  });
}

session("same-URL reload starts a new node registry", async ({ open, snapshot, call, read, inspect, attribute }) => {
  const pin = await open();
  const id = named(await snapshot(pin), "Save");
  assert.deepEqual(await call("reloadBrowserdPage", pin), { ok: true });
  const next = await inspect();
  assert.equal(next.url, pin.url);
  assert.ok(next.epoch > pin.epoch);
  await assert.rejects(read(pin, "title"), /Kitesurf\.readBrowserdPage failed/);
  await assert.rejects(attribute(next, id), /Kitesurf\.readBrowserdNode failed/);
  assert.deepEqual(await attribute(next, named(await snapshot(next), "Save")), { value: "before" });
});

session("pushState retires the pin but carries over existing node references", async ({
  open, snapshot, evaluate, inspect, attribute, requests,
}) => {
  const pin = await open();
  const id = named(await snapshot(pin), "Save");
  await evaluate('history.pushState({}, "", "/form?step=2")');
  const next = await inspect();
  assert.equal(next.url, pin.url + "?step=2");
  assert.equal(next.epoch, pin.epoch);
  assert.notEqual(next.token, pin.token);
  await assert.rejects(attribute(pin, id), /Kitesurf\.readBrowserdNode failed/);
  assert.deepEqual(await attribute(next, id), { value: "before" });
  assert.ok(!requests.some(request => request.url === next.url));
});

session("the broker forwards the session locale without the admission ticket", async ({ open, requests, ticket }) => {
  const pin = await open();
  const visits = requests.filter(request => request.url === pin.url);
  assert.equal(visits.length, 1);
  const request = visits[0];
  assert.equal(request.method, "GET");
  assert.equal(request.generation, pin.generation);
  assert.ok(Number.isSafeInteger(request.deadline));
  const headers = new Headers(request.headers);
  assert.equal(headers.get("accept-language"), "en-US,en;q=0.9");
  assert.equal(headers.has("authorization"), false);
  assert.equal(JSON.stringify(request).includes(ticket), false);
});

session("oversized inline reads stay bounded and the page remains usable", async ({
  open, read, snapshot, call, attribute, action,
}) => {
  const pin = await open("/large");
  const nodeId = named(await snapshot(pin), "Large");
  assert.deepEqual(await read(pin, "html"), { tooLarge: true });
  assert.deepEqual(await call("readBrowserdNode", pin, { nodeId, field: "html" }), { tooLarge: true });
  assert.deepEqual(await attribute(pin, nodeId), { tooLarge: true });
  assert.deepEqual(await action(pin, nodeId, "attribute", "DATA-VALUE"), { tooLarge: true });
  assert.deepEqual(await read(pin, "title"), { title: "Large fixture" });
  assert.deepEqual(await attribute(pin, nodeId, "id"), { value: "large" });
});

session("the 64 KiB attribute boundary counts escaped UTF-8 and the JSON wrapper", async ({
  open, snapshot, evaluate, attribute,
}) => {
  const pin = await open();
  const nodeId = named(await snapshot(pin), "Save");
  for (const value of ["가".repeat(21_841) + "x", '"'.repeat(32_762)]) {
    assert.equal(Buffer.byteLength(JSON.stringify({ value })), 65_536);
    const set = text => evaluate('document.querySelector("#save").setAttribute("data-value", ' + JSON.stringify(text) + ')');
    await set(value);
    assert.ok((await attribute(pin, nodeId)).value === value);
    await set(value + "x");
    assert.deepEqual(await attribute(pin, nodeId), { tooLarge: true });
  }
});

session("a filled value survives a real click, renderer lookup and fresh HTML read", async ({
  open, snapshot, action, read, attribute,
}) => {
  const pin = await open();
  const tree = await snapshot(pin);
  const input = named(tree, "Email");
  const button = named(tree, "Save");
  const email = "session@example.test";
  assert.deepEqual(await action(pin, input, "fill", email), { ok: true });
  assert.deepEqual(await action(pin, button, "click"), { ok: true });
  assert.deepEqual(await attribute(pin, button), { value: email });
  assert.deepEqual(await action(pin, button, "attribute", "Data-Value"), { value: email });
  assert.match((await read(pin, "html")).html, /<output[^>]*>session@example\.test<\/output>/);
});

session("detached snapshot references cannot be read or resolved", async ({ open, snapshot, evaluate, attribute, call }) => {
  const pin = await open();
  const nodeId = named(await snapshot(pin), "Save");
  await evaluate('document.querySelector("#save").remove()');
  await assert.rejects(attribute(pin, nodeId), /Kitesurf\.readBrowserdNode failed/);
  await assert.rejects(call("resolveBrowserdNode", pin, { nodeId }), /Kitesurf\.resolveBrowserdNode failed/);
  assert.ok(!(await snapshot(pin)).nodes.some(node => node.name === "Save"));
});

session("wheel dispatch is confirmed by a canceled event in the pinned document", async ({ open, evaluate, call }) => {
  const pin = await open();
  await evaluate('window.wheels = []; window.addEventListener("wheel", event => {' +
    'event.preventDefault(); wheels.push([event.deltaX, event.deltaY]); }, { passive: false })');
  const params = { action: "scroll", deltaX: 0, deltaY: 27 };
  assert.deepEqual(await call("actBrowserdPage", pin, params), { ok: true });
  await assert.rejects(call("actBrowserdPage", pin, { ...params, deltaY: 1.5 }), /Kitesurf\.actBrowserdPage failed/);
  assert.deepEqual(await evaluate("window.wheels"), [[0, 27]]);
});

session("a clipped PNG is bound to its document generation", async ({ inspect, open, command }) => {
  const blank = await inspect();
  const pin = await open();
  const capture = document => command("Page.captureScreenshot", {
    format: "png", fromSurface: true, captureBeyondViewport: false,
    browserdDocumentGeneration: document.epoch - 1,
    clip: { x: 0, y: 0, width: 16, height: 12, scale: 1 },
  });
  await assert.rejects(capture(blank), /Page\.captureScreenshot failed/);
  const png = Buffer.from((await capture(pin)).data, "base64");
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16), 16);
  assert.equal(png.readUInt32BE(20), 12);
});

session("revoking a live lease blocks reads, snapshots and further navigation", async ({
  open, revoke, read, snapshot, navigate, requests,
}) => {
  const pin = await open();
  revoke();
  await assert.rejects(read(pin, "title"), /Kitesurf\.readBrowserdPage failed/);
  await assert.rejects(snapshot(pin), /Kitesurf\.snapshotBrowserdPage failed/);
  await assert.rejects(navigate(pin, "/large"), /Kitesurf\.navigateBrowserdPage failed/);
  assert.ok(!requests.some(req => req.url.endsWith("/large")));
});

session("closing CDP ends the admitted connection at the broker", async ({ cdp, targetId, socket, ended, signal }) => {
  assert.equal((await cdp("Target.closeTarget", { targetId })).success, true);
  socket.close();
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(8_000)]);
  while (!ended.length) await delay(20, undefined, { signal: deadline });
  assert.equal(ended.length, 1);
  assert.ok(typeof ended[0] === "string" && ended[0].length > 0);
});
