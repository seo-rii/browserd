import assert from "node:assert/strict";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";

// Keep the socket on loopback; all navigations use named in-process fixture destinations.
export async function qualify(port, runId, onExit) {
  const origin = `http://127.0.0.1:${port}`;
  const stop = new AbortController();
  onExit.then(() => stop.abort(new Error("local Wrangler stopped")), (error) => stop.abort(error));
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(90_000)]);
  for (;;) {
    signal.throwIfAborted();
    try {
      const ready = await fetch(origin + "/fixture-ready", { signal });
      if (await ready.text() === runId) break;
    } catch (error) {
      if (signal.aborted) throw error;
    }
    await delay(250, undefined, { signal });
  }
  const socket = new WebSocket(`ws://127.0.0.1:${port}/devtools/browser`, {
    headers: { Authorization: "Bearer a" },
  });
  const events = AbortSignal.any([signal, AbortSignal.timeout(45_000)]);
  const disconnect = new AbortController();
  socket.addEventListener("close", () => disconnect.abort(new Error("CDP socket closed")));
  const live = AbortSignal.any([events, disconnect.signal]);
  let id = 0;
  const messages = new EventTarget();
  socket.addEventListener("message", (event) => {
    const packet = JSON.parse(event.data);
    if (packet.id !== undefined) messages.dispatchEvent(new CustomEvent(String(packet.id), { detail: packet }));
  });
  async function cdp(method, params = {}, sessionId) {
    const commandId = ++id;
    const reply = once(messages, String(commandId), { signal: live });
    socket.send(JSON.stringify({ id: commandId, method, params, sessionId }));
    const [event] = await reply;
    const packet = event.detail;
    assert.ok(!packet.error, method + " failed: " + JSON.stringify(packet.error));
    return packet.result;
  }

  try {
    await once(socket, "open", { signal: live });
    const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
    assert.equal(typeof targetId, "string");
    const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
    assert.equal(typeof sessionId, "string");
    await cdp("Page.enable", {}, sessionId);
    const fixture = "https://fixture.browserd.test";
    await cdp("Page.navigate", { url: fixture + "/read" }, sessionId);
    const expected = {
      document: "browserd fixture receipt", script: "script executed", style: "17px",
      frame: "frame document", pageFetch: "page fetch response", xhr: "page XHR response",
      offline: "failed",
    };
    const expression = `(() => {
      const text = id => document.getElementById(id)?.textContent;
      const main = document.querySelector("main");
      return {
        document: main?.textContent, script: text("script"),
        style: main && getComputedStyle(main).paddingLeft,
        frame: document.querySelector("iframe")?.contentDocument?.querySelector("p")?.textContent,
        pageFetch: text("fetch"), xhr: text("xhr"), offline: text("offline"), worker: text("worker"),
      };
    })()`;
    let observed = {};
    // A page can start its worker after the main document loads. Bound the observation window.
    const until = Date.now() + 12_000;
    for (let attempt = 0; attempt < 80 && Date.now() < until; attempt++) {
      const reply = await cdp("Runtime.evaluate", { expression, returnByValue: true }, sessionId);
      observed = reply.result?.value ?? {};
      if (Object.entries(expected).every(([name, value]) => observed[name] === value) && observed.worker) break;
      await delay(150, undefined, { signal: live });
    }

    await cdp("Page.navigate", { url: fixture + "/redirect" }, sessionId).catch(() => {});
    const outside = "https://outside.browserd.test/";
    const has = (log, url) => log.some(([id, target]) => id === "a" && target === url);
    let evidence;
    for (let attempt = 0; attempt < 40; attempt++) {
      evidence = await (await fetch(origin + "/fixture-observations", { signal: live })).json();
      if (has(evidence.denied, outside)) break;
      await delay(100, undefined, { signal: live });
    }

    const reached = path => has(evidence.forwarded, fixture + path) && has(evidence.visits, fixture + path);
    const worker = observed.worker === "worker fetch response" && reached("/worker.js") && reached("/worker.txt")
      ? "observed" : "unverified";
    console.log(JSON.stringify({ observed, dedicatedWorker: worker, ...evidence }));
    assert.equal(evidence.overflow, false, "receipt limit reached");
    if (observed.worker === "worker fetch response") {
      assert.equal(worker, "observed", "worker result has no matching script and fetch receipts");
    }
    for (const [name, value] of Object.entries(expected)) assert.equal(observed[name], value, name);
    for (const path of ["/read", "/frame", "/style.css", "/page.js", "/fetch.txt", "/xhr.txt", "/redirect"]) {
      assert.ok(reached(path), "missing policy or destination receipt for " + path);
    }
    for (const denied of [outside, fixture + "/policy-offline"]) {
      assert.ok(has(evidence.denied, denied), "missing denial for " + denied);
      assert.ok(!has(evidence.visits, denied), "denied request reached destination");
    }
    assert.ok(evidence.visits.every(([id, url]) => id === "a" && new URL(url).origin === fixture));
    const sorted = list => list.map(entry => JSON.stringify(entry)).sort();
    assert.deepEqual(sorted(evidence.visits), sorted(evidence.forwarded), "unpaired policy/destination receipts");
    assert.equal((await cdp("Target.closeTarget", { targetId })).success, true);
  } finally {
    socket.close();
  }
}
