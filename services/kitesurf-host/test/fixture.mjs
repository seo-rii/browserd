import { WorkerEntrypoint } from "cloudflare:workers";

const allowedOrigin = "https://fixture.browserd.test";
const spent = new Set();
const leases = new Map();
let nextGeneration = 1n;
const ended = [];
const visits = [];
const forwarded = [];
const denied = [];
let overflow = false;

function record(log, id, url) {
  if (log.length >= 128) {
    overflow = true;
    throw new Error("fixture receipt limit reached");
  }
  log.push([id, url]);
}

const page = `<!doctype html>
<link rel="stylesheet" href="/style.css">
<main>browserd fixture receipt</main>
<iframe src="/frame"></iframe>
<output id="script"></output><output id="fetch"></output><output id="xhr"></output>
<output id="offline"></output><output id="worker"></output>
<script src="/page.js"></script>`;

const script = `
const show = (name, text) => { document.getElementById(name).textContent = text; };
show("script", "script executed");
fetch("/fetch.txt").then(r => r.text()).then(text => show("fetch", text));
const xhr = new XMLHttpRequest();
xhr.open("GET", "/xhr.txt");
xhr.onload = () => show("xhr", xhr.responseText);
xhr.send();
fetch("/policy-offline").then(r => show("offline", r.ok ? "unexpected success" : "failed"),
                              () => show("offline", "failed"));
if (typeof Worker === "function") {
  const worker = new Worker("/worker.js");
  worker.onmessage = event => { show("worker", event.data); worker.terminate(); };
  worker.onerror = () => { show("worker", "error"); worker.terminate(); };
  worker.postMessage("read");
} else {
  show("worker", "unavailable");
}`;

const routes = new Map([
  ["/worker-read", ["text/html", "<!doctype html><html><head><title>Owned worker fixture</title></head><body><main>Fenced fixture text</main></body></html>"]],
  ["/guarded-input", ["text/html", `<!doctype html><input id="field"><output id="events">0</output>
    <script>document.getElementById("field").addEventListener("input", () => {
      const counter = document.getElementById("events"); counter.textContent = String(Number(counter.textContent) + 1);
    });</script>`]],
  ["/read", ["text/html", page]],
  ["/storage", ["text/html", "<!doctype html><main>storage fixture</main>"]],
  ["/frame", ["text/html", "<!doctype html><p>frame document</p>"]],
  ["/style.css", ["text/css", "main { padding-left: 17px; }"]],
  ["/page.js", ["text/javascript", script]],
  ["/fetch.txt", ["text/plain", "page fetch response"]],
  ["/xhr.txt", ["text/plain", "page XHR response"]],
  ["/worker.js", ["text/javascript", `
    self.onmessage = async () => {
      const r = await fetch("/worker.txt");
      self.postMessage(await r.text());
    };`]],
  ["/worker.txt", ["text/plain", "worker fetch response"]],
]);

// These fixed tickets and in-memory leases exist only inside the workerd test.
export class Policy extends WorkerEntrypoint {
  claim(ticket, engine, profile) {
    if (engine !== "615b974a367b8a1751893c2e569330a447c84f97" || profile !== "browserd-fixture-read-v1") {
      throw new Error("unknown build");
    }
    if (ticket === "offline") throw new Error("fixture admission offline");
    if (ticket === "expired") return { id: ticket, expiresAt: 0 };
    if (!["a", "b", "slow", "reader"].includes(ticket)) return null;
    if (spent.has(ticket)) return null;
    spent.add(ticket);
    const id = ticket === "reader" ? "fixture-private-egress-capability" : ticket;
    const grant = { id, leaseId: ticket, generation: String(nextGeneration++), expiresAt: Date.now() + (ticket === "slow" ? 250 : 60_000) };
    if (ticket === "reader") {
      grant.leaseId = "worker-reader-lease";
      grant.instanceId = "70b082bb-5f1a-4f38-a6e9-93829343a730";
    }
    leases.set(id, { grant, active: true });
    return grant;
  }

  fixtureReadActive(id, instance, generation) {
    const entry = leases.get(id);
    return entry?.active === true && entry.grant.leaseId === "worker-reader-lease" && entry.grant.instanceId === instance &&
      entry.grant.generation === generation && Date.now() < entry.grant.expiresAt;
  }

  async forward(id, generation, request, deadline) {
    if (id === "slow") await scheduler.wait(400);
    const recordForLease = leases.get(id);
    const receiptId = recordForLease?.grant.leaseId ?? "unassigned";
    if (!recordForLease?.active || generation !== recordForLease.grant.generation ||
        !Number.isSafeInteger(deadline) || Date.now() >= deadline || Date.now() >= recordForLease.grant.expiresAt ||
        new URL(request.url).origin !== allowedOrigin ||
        request.url.endsWith("/policy-offline") || request.redirect !== "manual") {
      record(denied, receiptId, request.url);
      throw new Error("fixture policy denied");
    }
    record(forwarded, receiptId, request.url);
    return this.ctx.exports.Destination.receive(receiptId, request);
  }

  endConnection(id, generation, connectionId) {
    const recordForLease = leases.get(id);
    if (!recordForLease || recordForLease.grant.generation !== generation || !recordForLease.active) return;
    recordForLease.active = false;
    record(ended, recordForLease.grant.leaseId, connectionId);
  }

  observations() {
    return { ended, held: leases.size };
  }
}

export class Destination extends WorkerEntrypoint {
  receive(id, request) {
    record(visits, id, request.url);
    if (request.url.endsWith("/redirect")) {
      return Response.redirect("https://outside.browserd.test/", 302);
    }
    const resource = routes.get(new URL(request.url).pathname);
    if (!resource) return new Response(null, { status: 404 });
    const [type, body] = resource;
    return new Response(body, { headers: { "content-type": type + "; charset=utf-8", "cache-control": "no-store" } });
  }

  visits() {
    return visits;
  }
}

// Local qualification front controller. Only fixture.mjs serve/qualify puts it on loopback.
export default {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/fixture-ready") {
      return new Response(env.FIXTURE_RUN_ID);
    }
    if (request.method === "GET" && path === "/fixture-observations") {
      return Response.json({ visits: await ctx.exports.Destination.visits(), forwarded, denied, overflow, ended, held: leases.size });
    }
    return env.CDP.fetch(request);
  },
};
