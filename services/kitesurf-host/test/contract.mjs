import { createHooks, ENGINE_REVISION } from "./hooks.mjs";
export { SessionEgress } from "./egress.mjs";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

async function rejects(operation, message) {
  try {
    await operation();
  } catch {
    return;
  }
  throw new Error(message);
}

function upgrade(ticket, path = "/devtools/browser") {
  const headers = { Upgrade: "websocket" };
  if (ticket !== undefined) headers.Authorization = `Bearer ${ticket}`;
  return new Request("https://host.browserd.test" + path, { headers });
}

export default {
  async test(_, env, ctx) {
    const build = { ...env, KITESURF_ENV: "local", KITESURF_VERSION: ENGINE_REVISION };
    const unused = createHooks();
    await rejects(() => unused.egress(), "unadmitted connection returned an outbound");
    for (const [req, config, status] of [
      [upgrade(), build, 401],
      [upgrade("unknown"), build, 403],
      [upgrade("a", "/json/version"), build, 404],
      [upgrade("a", "/devtools/browser?debug=1"), build, 404],
      [upgrade("expired"), build, 503],
      [upgrade("offline"), build, 503],
      [upgrade("a"), { ...build, BROWSERD_POLICY: null }, 503],
      [upgrade("a"), { ...build, KITESURF_VERSION: "other" }, 503],
      [upgrade("a"), { ...build, KITESURF_ALLOW_PRIVATE_NETWORK: "1" }, 503],
    ]) {
      check((await unused.admit(req, config, ctx)).status === status, "unexpected admission result");
      await rejects(() => unused.egress(), "rejected connection received egress");
    }

    const [first, second] = [createHooks(), createHooks()];
    const admissions = await Promise.all([first.admit(upgrade("a"), build, ctx), second.admit(upgrade("b"), build, ctx)]);
    check(admissions.every((value) => value === null), "valid claim denied");
    check((await createHooks().admit(upgrade("a"), build, ctx)).status === 403, "spent ticket admitted");

    const firstUrl = "https://fixture.browserd.test/read";
    const reply = await first.egress().fetch(new Request(firstUrl, { headers: { "x-session-id": "b" } }));
    check((await reply.text()).includes("<main>browserd fixture receipt</main>"), "fixture read failed");
    const redirected = await second.egress().fetch(new Request("https://fixture.browserd.test/redirect", { redirect: "manual" }));
    check(redirected.status === 302, "relay followed redirect internally");
    await rejects(() => second.egress().fetch(new Request(redirected.headers.get("location"))), "redirect escaped policy");
    await rejects(() => first.egress().fetch(new Request("https://fixture.browserd.test/policy-offline")), "offline policy allowed");
    await rejects(() => first.egress().fetch(new Request(firstUrl, { method: "POST" })), "mutation allowed");
    await rejects(() => first.egress().fetch(new Request(firstUrl, { headers: { Upgrade: "websocket" } })), "upgrade allowed");
    const expired = ctx.exports.SessionEgress({ props: { id: "a", expiresAt: 0 } });
    await rejects(() => expired.fetch(new Request(firstUrl)), "expired lease allowed");
    await env.BROWSERD_POLICY.revoke("a");
    check((await createHooks().admit(upgrade("a"), build, ctx)).status === 403, "revoked ticket was reused");
    await rejects(() => first.egress().fetch(new Request(firstUrl)), "revoked grant allowed");
    const slow = createHooks();
    check(await slow.admit(upgrade("slow"), build, ctx) === null, "short lease rejected");
    await rejects(() => slow.egress().fetch(new Request(firstUrl)), "late policy decision allowed");
    // Give the bridge time to resume its delayed call and observe the expired dispatch deadline.
    await scheduler.wait(450);
    check(JSON.stringify(await env.DEST.visits()) === JSON.stringify([
      ["a", firstUrl], ["b", "https://fixture.browserd.test/redirect"],
    ]), "unexpected destination receipts");
  },
};
