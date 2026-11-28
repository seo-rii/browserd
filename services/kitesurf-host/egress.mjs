import { WorkerEntrypoint } from "cloudflare:workers";
import { validGeneration } from "./hooks.mjs";

// Workerd can carry this loopback service binding in the page isolate's outbound props.
export class SessionEgress extends WorkerEntrypoint {
  async fetch(request) {
    const { id, generation, expiresAt, renewable } = this.ctx.props;
    if (!id || !validGeneration(generation) || (!renewable && !(Date.now() < expiresAt))) throw new Error("browserd egress lease expired");
    const url = new URL(request.url);
    if (!["http:", "https:"].includes(url.protocol) || !["GET", "HEAD"].includes(request.method) ||
        request.headers.has("upgrade") || url.username || url.password) {
      throw new Error("request outside browserd read profile");
    }

    // Keep the grant out of origin headers. The bridge must authorize the actual hop.
    // An exception ends this call, including when the binding has disappeared.
    const deadline = renewable ? Date.now() + 10_000 : Math.min(Date.now() + 10_000, expiresAt);
    const hop = new Request(url, { method: request.method, headers: request.headers, redirect: "manual" });
    let timer;
    try {
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("egress deadline")), deadline - Date.now());
      });
      return await Promise.race([this.env.BROWSERD_POLICY.forward(id, generation, hop, deadline), timeout]);
    } catch {
      throw new Error("browserd egress unavailable");
    } finally {
      clearTimeout(timer);
    }
  }
}
