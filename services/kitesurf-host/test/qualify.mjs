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
    const read = "https://fixture.browserd.test/read";
    await cdp("Page.navigate", { url: read }, sessionId);
    for (;;) {
      live.throwIfAborted();
      const evaluated = await cdp("Runtime.evaluate", {
        expression: "document.querySelector('main')?.textContent", returnByValue: true,
      }, sessionId);
      if (evaluated.result?.value === "browserd fixture receipt") break;
      await delay(100, undefined, { signal: live });
    }

    const redirect = "https://fixture.browserd.test/redirect";
    // A denied navigation may report either a CDP error or a network error result.
    await cdp("Page.navigate", { url: redirect }, sessionId).catch(() => {});
    const outside = "https://outside.browserd.test/";
    for (;;) {
      live.throwIfAborted();
      const evidence = await (await fetch(origin + "/fixture-observations", { signal: live })).json();
      if (evidence.denied.some(([id, url]) => id === "a" && url === outside)) {
        for (const expected of [read, redirect]) {
          assert.ok(evidence.visits.some(([id, url]) => id === "a" && url === expected));
        }
        assert.ok(evidence.visits.every(([id, url]) => id === "a" && new URL(url).origin === new URL(read).origin));
        console.log(JSON.stringify({ observedText: "browserd fixture receipt", ...evidence }));
        break;
      }
      await delay(100, undefined, { signal: live });
    }
    assert.equal((await cdp("Target.closeTarget", { targetId })).success, true);
  } finally {
    socket.close();
  }
}
