import { WorkerEntrypoint } from "cloudflare:workers";

const allowedOrigin = "https://fixture.browserd.test";
const spent = new Set();
const leases = new Set();
const visits = [];
const denied = [];

// These fixed tickets and in-memory leases exist only inside the workerd test.
export class Policy extends WorkerEntrypoint {
  claim(ticket, engine, profile) {
    if (engine !== "615b974a367b8a1751893c2e569330a447c84f97" || profile !== "browserd-fixture-read-v1") {
      throw new Error("unknown build");
    }
    if (ticket === "offline") throw new Error("fixture admission offline");
    if (ticket === "expired") return { id: ticket, expiresAt: 0 };
    if (!["a", "b", "slow"].includes(ticket)) return null;
    if (spent.has(ticket)) return null;
    spent.add(ticket);
    leases.add(ticket);
    return { id: ticket, expiresAt: Date.now() + (ticket === "slow" ? 250 : 60_000) };
  }

  async forward(id, request, deadline) {
    if (id === "slow") await scheduler.wait(400);
    if (!leases.has(id) || !Number.isSafeInteger(deadline) || Date.now() >= deadline || new URL(request.url).origin !== allowedOrigin ||
        request.url.endsWith("/policy-offline") || request.redirect !== "manual") {
      denied.push([id, request.url]);
      throw new Error("fixture policy denied");
    }
    return this.ctx.exports.Destination.receive(id, request);
  }

  revoke(id) {
    leases.delete(id);
  }
}

export class Destination extends WorkerEntrypoint {
  receive(id, request) {
    visits.push([id, request.url]);
    if (request.url.endsWith("/redirect")) {
      return Response.redirect("https://outside.browserd.test/", 302);
    }
    return new Response("<!doctype html><main>browserd fixture receipt</main>", {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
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
      return Response.json({ visits: await ctx.exports.Destination.visits(), denied });
    }
    return env.CDP.fetch(request);
  },
};
