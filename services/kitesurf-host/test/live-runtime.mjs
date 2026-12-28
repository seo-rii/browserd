// Run a client against the packaged session host. Only the private egress daemon
// is replaced. The engine and its policy worker come from the runtime bundle.
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { json } from "node:stream/consumers";
import { setTimeout as delay } from "node:timers/promises";
import { ENGINE_REVISION, SESSION_PROFILE } from "../hooks.mjs";

export const origin = "https://fixture.browserd.test";
export const form = '<!doctype html><meta charset="utf-8"><title>Session fixture</title>' +
  '<main><input id="email" aria-label="Email">' +
  '<button id="save" aria-label="Save" data-value="before">Save</button>' +
  '<output id="result"></output></main>' +
  '<script>document.querySelector("#save").addEventListener("click", function () {' +
  'const value = document.querySelector("#email").value;' +
  'this.setAttribute("data-value", value); document.querySelector("#result").textContent = value;' +
  '});</script>';
const pages = new Map([
  ["/form", form],
  ["/large", '<!doctype html><title>Large fixture</title>' +
    '<button id="large" aria-label="Large" data-value="' + "x".repeat(70_000) + '">Large</button>'],
]);

function fixtureBroker() {
  const ticket = randomBytes(32).toString("hex");
  const id = randomBytes(32).toString("hex");
  const instanceId = randomUUID();
  const generation = "1";
  const requests = [];
  const noContent = new Set(["/empty"]);
  const ended = [];
  let claimed = false;
  let active = true;
  const broker = createServer(async (req, res) => {
    const deny = () => res.writeHead(403).end();
    const reply = body => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    try {
      if (req.method !== "POST") return deny();
      const body = await json(req);
      if (req.url === "/v1/kitesurf/claim") {
        if (claimed || req.headers.authorization !== "Bearer " + ticket ||
            body.engine !== ENGINE_REVISION || body.profile !== SESSION_PROFILE) return deny();
        claimed = true;
        return reply({ id, leaseId: "session-lease", generation, instanceId, expiresAt: Date.now() + 60_000 });
      }
      if (!claimed || req.headers.authorization !== "Bearer " + id || body.generation !== generation) return deny();
      if (req.url === "/v1/kitesurf/end") {
        ended.push(body.connectionId);
        active = false;
        return res.writeHead(204).end();
      }
      if (!active) return deny();
      if (req.url === "/v1/kitesurf/read-active" && body.instanceId === instanceId) return res.writeHead(204).end();
      if (req.url !== "/v1/kitesurf/forward") return deny();
      requests.push(body);
      const url = new URL(body.url);
      if (url.origin !== origin || body.method !== "GET") return deny();
      const html = pages.get(url.pathname);
      const status = noContent.has(url.pathname) ? 204 : html ? 200 : 404;
      return reply({
        status,
        headers: [["content-type", "text/html; charset=utf-8"], ["cache-control", "no-store"]],
        body: status === 200 ? Buffer.from(html).toString("base64") : "",
      });
    } catch {
      res.writeHead(400).end();
    }
  });
  return { broker, ticket, instanceId, requests, noContent, ended, revoke() { active = false; } };
}

export async function withRuntime(run) {
  const path = process.env.BROWSERD_KITESURF_RUNTIME;
  if (!path) throw new Error("Set BROWSERD_KITESURF_RUNTIME to the packaged Kitesurf bundle directory");
  const runtime = resolve(path);
  const dir = await mkdtemp(join(tmpdir(), "browserd-live-"));
  const socketPath = join(dir, "engine.sock");
  const brokerPath = join(dir, "broker.sock");
  const { broker, ...fixture } = fixtureBroker();
  try {
    broker.listen(brokerPath);
    await once(broker, "listening");
    const child = spawn(join(runtime, "workerd"), [
      "serve", "--experimental", "--socket-addr", "engine=unix:" + socketPath,
      "--external-addr", "broker=unix:" + brokerPath, "runtime.capnp",
    ], { cwd: join(runtime, "host"), env: { TZ: "UTC", LC_ALL: "en_US.UTF-8" }, stdio: ["ignore", "ignore", "pipe"] });
    // Closing a page intentionally terminates its isolate. Keep workerd's
    // diagnostic tail for failed runs without flooding the test report.
    let diagnostics = "";
    child.stderr.setEncoding("utf8").on("data", chunk => {
      diagnostics = (diagnostics + chunk).slice(-16_384);
    });
    const stopped = new AbortController();
    child.on("error", error => stopped.abort(error));
    const closed = new Promise(resolve => child.once("close", (code, signal) => {
      stopped.abort(new Error("workerd exited with " + (signal ?? code)));
      resolve();
    }));
    try {
      const deadline = AbortSignal.any([AbortSignal.timeout(15_000), stopped.signal]);
      while (true) {
        deadline.throwIfAborted();
        // The socket path may appear before workerd starts accepting clients.
        // Probe just the transport, leaving the one-use ticket for the test.
        const probe = createConnection(socketPath);
        try {
          await once(probe, "connect", { signal: deadline });
          break;
        } catch (error) {
          if (!["ENOENT", "ECONNREFUSED"].includes(error.code)) throw error;
        } finally {
          probe.destroy();
        }
        await delay(20, undefined, { signal: deadline });
      }
      const result = await run({ ...fixture, origin, socketPath, signal: stopped.signal });
      stopped.signal.throwIfAborted();
      return result;
    } catch (error) {
      if (diagnostics) console.error(diagnostics);
      throw error;
    } finally {
      child.kill();
      const kill = setTimeout(() => child.kill("SIGKILL"), 2_000);
      await closed;
      clearTimeout(kill);
    }
  } finally {
    broker.close();
    broker.closeAllConnections();
    await rm(dir, { recursive: true, force: true });
  }
}

// node test/live-runtime.mjs <client executable> [args...]
if (import.meta.main) {
  const [command, ...args] = process.argv.slice(2);
  if (!command) throw new Error("Expected a client executable and optional arguments");
  await withRuntime(async ({ socketPath, ticket, origin, signal }) => {
    const client = spawn(command, args, {
      stdio: "inherit", signal,
      env: {
        ...process.env,
        BROWSERD_KITESURF_TEST_SOCKET: socketPath,
        BROWSERD_KITESURF_TEST_TICKET: ticket,
        BROWSERD_KITESURF_TEST_URL: origin + "/form",
      },
    });
    const [code, reason] = await once(client, "close");
    if (code !== 0) throw new Error("Session client exited with " + (reason ?? code));
  });
}
