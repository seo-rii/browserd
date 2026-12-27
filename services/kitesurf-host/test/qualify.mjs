import assert from "node:assert/strict";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";

export async function connect(port, ticket, signal) {
  const socket = new WebSocket(`ws://127.0.0.1:${port}/devtools/browser`, {
    headers: { Authorization: `Bearer ${ticket}` },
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
    return { cdp, socket, live };
  } catch (error) {
    socket.close();
    throw error;
  }
}

export async function createPage(cdp) {
  const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
  assert.equal(typeof targetId, "string");
  const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
  assert.equal(typeof sessionId, "string");
  await cdp("Page.enable", {}, sessionId);
  return { targetId, sessionId };
}

async function storageFixture(cdp, sessionId, url, signal) {
  await cdp("Page.navigate", { url }, sessionId);
  const evaluate = async expression => {
    const reply = await cdp("Runtime.evaluate", { expression, returnByValue: true }, sessionId);
    assert.ok(!reply.exceptionDetails, "storage fixture evaluation failed");
    return reply.result?.value;
  };
  for (let attempt = 0; attempt < 40; attempt++) {
    if (await evaluate("document.querySelector('main')?.textContent") === "storage fixture") {
      return evaluate;
    }
    await delay(100, undefined, { signal });
  }
  throw new Error("storage fixture document did not load");
}

async function verifyStorage(port, signal, firstCdp, firstSession, origin, url) {
  const read = `(() => {
    const cookie = document.cookie.split(";").map(v => v.trim()).find(v => v.startsWith("browserd_fixture="));
    return { cookie: cookie?.slice("browserd_fixture=".length) ?? null, storage: localStorage.getItem("browserd_fixture") };
  })()`;
  const store = marker => `(() => {
    document.cookie = "browserd_fixture=" + ${JSON.stringify(marker)} + "; Path=/";
    localStorage.setItem("browserd_fixture", ${JSON.stringify(marker)});
  })()`;
  const first = await storageFixture(firstCdp, firstSession, url, signal);
  const firstBefore = await first(read);
  await first(store("first"));
  const firstAfter = await first(read);
  const secondClient = await connect(port, "b", signal);
  try {
    const { targetId, sessionId } = await createPage(secondClient.cdp);
    const second = await storageFixture(secondClient.cdp, sessionId, url, secondClient.live);
    const secondBefore = await second(read);
    await second(store("second"));
    const secondAfter = await second(read);
    const firstAgain = await first(read);
    const checks = {};
    for (const key of ["cookie", "storage"]) {
      checks[key] = {
        firstInitiallyEmpty: firstBefore[key] === null, firstWriteVisible: firstAfter[key] === "first",
        secondInitiallyEmpty: secondBefore[key] === null, secondWriteVisible: secondAfter[key] === "second",
        firstStillOwnsValue: firstAgain[key] === "first",
      };
    }
    const receipts = await (await fetch(origin + "/fixture-observations", { signal })).json();
    const storageReceipts = Object.fromEntries(["a", "b"].map(id => {
      const count = entries => entries.filter(([lease, target]) => lease === id && target === url).length;
      return [id, { forwarded: count(receipts.forwarded), visits: count(receipts.visits) }];
    }));
    console.log(JSON.stringify({ sameOriginStorage: checks, storageReceipts }));
    assert.equal(receipts.overflow, false);
    for (const [id, { forwarded, visits }] of Object.entries(storageReceipts)) {
      assert.ok(forwarded > 0 && visits === forwarded, "missing paired storage document receipts for " + id);
    }
    for (const [key, result] of Object.entries(checks)) {
      for (const [step, passed] of Object.entries(result)) assert.equal(passed, true, key + " " + step);
    }
    assert.equal((await secondClient.cdp("Target.closeTarget", { targetId })).success, true);
  } finally {
    secondClient.socket.close();
  }
}

// Keep the socket on loopback; all navigations use named in-process fixture destinations.
export async function qualify(port, runId, onExit, checkInput) {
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
  const { cdp, socket, live } = await connect(port, "a", signal);
  try {
    const { targetId, sessionId } = await createPage(cdp);
    if (checkInput) await checkInput(cdp, sessionId, live);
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
    await verifyStorage(port, live, cdp, sessionId, origin, fixture + "/storage");
    assert.equal((await cdp("Target.closeTarget", { targetId })).success, true);
  } finally {
    socket.close();
  }

  // Disconnect can reach the private policy service after the CDP close acknowledgment.
  const deadline = Date.now() + 8_000;
  for (;;) {
    const { ended, held, overflow } = await (await fetch(origin + "/fixture-observations", { signal })).json();
    if (ended.length === 2) {
      assert.equal(overflow, false);
      assert.deepEqual(ended.map(([lease]) => lease).sort(), ["a", "b"]);
      assert.ok(ended.every(([, connection]) => typeof connection === "string" && connection.length > 0));
      assert.equal(new Set(ended.map(([, connection]) => connection)).size, 2);
      assert.equal(held, 2, "logical disconnect returned physical capacity");
      console.log(JSON.stringify({ endedConnections: ended.length, held }));
      break;
    }
    assert.ok(Date.now() < deadline, "missing logical session-end notification");
    await delay(100, undefined, { signal });
  }
}
