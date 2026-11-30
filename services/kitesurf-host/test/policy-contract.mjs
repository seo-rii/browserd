import { WorkerEntrypoint } from "cloudflare:workers";

const ticket = "a".repeat(64);
const lease = "b".repeat(64);
const generation = "18446744073709551615";
const approved = "https://site.test";
let ended = false;
function check(value) { if (!value) throw new Error("fixed service contract mismatch"); }
async function rejects(fn) {
  try { await fn(); } catch { return; }
  throw new Error("unexpected capability");
}

export class Native extends WorkerEntrypoint {
  async fetch(request) {
    const url = new URL(request.url);
    check(url.origin === "https://browserd-egress.internal" && request.method === "POST");
    const payload = await request.json();
    const token = request.headers.get("authorization");
    if (url.pathname === "/v1/kitesurf/claim") {
      if (token !== "Bearer " + ticket) return new Response(null, { status: 403 });
      check(payload.engine === "engine" && payload.profile === "profile");
      return Response.json({ id: lease, generation, expiresAt: Date.now() + 10000 });
    }
    check(token === "Bearer " + lease && payload.generation === generation);
    if (url.pathname === "/v1/kitesurf/end") {
      check(payload.connectionId === "socket-1");
      ended = true;
      return new Response(null, { status: 204 });
    }
    check(url.pathname === "/v1/kitesurf/forward");
    if (ended || new URL(payload.url).origin !== approved) return new Response(null, { status: 403 });
    const headers = new Headers(payload.headers);
    check(headers.get("cookie") === "sid=site" && !headers.has("authorization"));
    if (payload.url.endsWith("/submit")) {
      check(payload.method === "POST" && payload.body === "c3VibWl0");
      return Response.json({ status: 201, headers: [], body: "" });
    }
    if (payload.url.endsWith("/redirect")) return Response.json({
      status: 302, headers: [["location", "https://other.test/"]], body: "",
    });
    if (payload.url.endsWith("/invalid")) return Response.json({ status: 200, headers: [], body: "++" });
    if (payload.method === "HEAD") return Response.json({ status: 200, headers: [["content-length","3"]], body: "" });
    return Response.json({ status: 200, headers: [["set-cookie", "first=1"], ["set-cookie", "second=2"]], body: "AP8B" });
  }
}

export default {
  async test(_, env) {
    check(await env.POLICY.claim("x", "engine", "profile") === null);
    check(await env.POLICY.claim(lease, "engine", "profile") === null);
    const grant = await env.POLICY.claim(ticket, "engine", "profile");
    check(grant.id === lease && grant.generation === generation);
    const read = (url, method = "GET", deadline = Date.now() + 10000) => env.POLICY.forward(
      lease, generation, new Request(url, { method, headers: { cookie: "sid=site" }, redirect: "manual" }), deadline);
    const reply = await read(approved + "/");
    check(reply.headers.getSetCookie().length === 2);
    check([...new Uint8Array(await reply.arrayBuffer())].join() === "0,255,1");
    const head = await read(approved + "/", "HEAD");
    check(head.headers.get("content-length") === "3" && await head.text() === "");
    const moved = await read(approved + "/redirect");
    check(moved.status === 302 && moved.headers.get("location") === "https://other.test/");
    await rejects(() => read(moved.headers.get("location")));
    await rejects(() => read(approved + "/invalid"));
    await rejects(() => read(approved + "/", "GET", Date.now() - 1));
    await rejects(() => read(approved + "/", "POST"));
    const posted = await env.POLICY.forwardSession(lease, generation,
      new Request(approved + "/submit", { method: "POST", redirect: "manual", headers: { cookie: "sid=site" }, body: "submit" }), Date.now() + 10000);
    check(posted.status === 201);
    await env.POLICY.endConnection(lease, generation, "socket-1");
    await rejects(() => read(approved + "/"));
  },
};
