// The engine calls host() once per request. Each hook set owns exactly one admission.
export const ENGINE_REVISION = "615b974a367b8a1751893c2e569330a447c84f97";
export const HOST_PROFILE = "browserd-fixture-read-v1";

export function createHooks() {
  let outbound;
  return {
    async admit(request, env, ctx) {
      const url = new URL(request.url);
      if (request.method !== "GET" || url.pathname !== "/devtools/browser" || url.search ||
          request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return new Response(null, { status: 404 });
      }
      if (request.headers.has("origin")) return new Response(null, { status: 403 });
      const bearer = /^Bearer ([A-Za-z0-9._~-]{1,512})$/.exec(request.headers.get("authorization") ?? "");
      if (!bearer) return new Response(null, { status: 401 });

      if (env.KITESURF_VERSION !== ENGINE_REVISION || env.KITESURF_ENV !== "local" ||
          env.KITESURF_ALLOW_PRIVATE_NETWORK === "1" || env.KITESURF_NATIVE_EVAL === "1" ||
          !env.BROWSERD_POLICY || typeof ctx.exports?.SessionEgress !== "function") {
        return new Response(null, { status: 503 });
      }

      let deadline;
      try {
        const timeout = new Promise((_, reject) => {
          deadline = setTimeout(() => reject(new Error("admission deadline")), 5000);
        });
        const lease = await Promise.race([
          env.BROWSERD_POLICY.claim(bearer[1], ENGINE_REVISION, HOST_PROFILE), timeout,
        ]);
        if (lease === null) return new Response(null, { status: 403 });
        if (!lease || typeof lease.id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(lease.id) ||
            !Number.isSafeInteger(lease.expiresAt) || lease.expiresAt <= Date.now()) {
          return new Response(null, { status: 503 });
        }
        const binding = ctx.exports.SessionEgress({ props: { id: lease.id, expiresAt: lease.expiresAt } });
        if (!binding || typeof binding.fetch !== "function") return new Response(null, { status: 503 });
        outbound = binding;
        return null;
      } catch {
        return new Response(null, { status: 503 });
      } finally {
        clearTimeout(deadline);
      }
    },

    egress() {
      if (!outbound) throw new Error("CDP connection has no admitted egress");
      return outbound;
    },
  };
}
