import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createConnection, createServer } from "node:net";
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
      return await run(cdp, socket);
    } finally {
      socket.close();
    }
  } finally {
    proxy.close();
    for (const peer of peers) peer.destroy();
  }
}

export async function withPage(run) {
  return withRuntime(fixture => withCdp(fixture, async (cdp, socket) => {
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
    return run({ ...fixture, cdp, socket, targetId, inspect, call, navigate, open, command,
      read, snapshot, attribute, evaluate, action });
  }));
}

export function named(snapshot, name) {
  const node = snapshot.nodes.find(node => node.name === name);
  assert.ok(node && node.nodeId > 0, "expected a reference for " + name);
  return node.nodeId;
}
