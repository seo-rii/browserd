// The engine calls host() once per request. Each hook set owns exactly one admission.
export const ENGINE_REVISION = "615b974a367b8a1751893c2e569330a447c84f97";
export const HOST_PROFILE = "browserd-fixture-read-v1";

// u64 generations are strings on the JS/Rust boundary to preserve all bits.
export function validGeneration(value) {
  return typeof value === "string" && /^[1-9][0-9]{0,19}$/.test(value) &&
    (value.length < 20 || value <= "18446744073709551615");
}

export const SESSION_PROFILE = "browserd-session-read-v1";

export function createHooks(onAdmission, profile = HOST_PROFILE) {
  let outbound;
  let admitted;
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
          env.BROWSERD_POLICY.claim(bearer[1], ENGINE_REVISION, profile), timeout,
        ]);
        if (lease === null) return new Response(null, { status: 403 });
        if (!lease || typeof lease.id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(lease.id) ||
            !validGeneration(lease.generation) || !Number.isSafeInteger(lease.expiresAt) || lease.expiresAt <= Date.now()) {
          return new Response(null, { status: 503 });
        }
        const binding = ctx.exports.SessionEgress({ props: { id: lease.id, generation: lease.generation, expiresAt: lease.expiresAt, renewable: profile === SESSION_PROFILE } });
        if (!binding || typeof binding.fetch !== "function") return new Response(null, { status: 503 });
        admitted = { id: lease.id, generation: lease.generation };
        onAdmission?.(lease);
        outbound = binding;
        return null;
      } catch {
        return new Response(null, { status: 503 });
      } finally {
        clearTimeout(deadline);
      }
    },

    telemetry({ meta, env, waitUntil }) {
      // The engine constructs one sink for the admitted WebSocket. A target close is
      // not a session end, and a session end is not a resource reclamation receipt.
      const grant = admitted;
      if (!grant) return;
      let ended = false;
      return {
        emit(event) {
          if (event.name !== "session_end" || ended) return;
          ended = true;
          outbound = undefined;
          waitUntil(env.BROWSERD_POLICY.endConnection(grant.id, grant.generation, meta.sessionId));
        },
      };
    },

    egress() {
      if (!outbound) throw new Error("CDP connection has no admitted egress");
      return outbound;
    },
  };
}
