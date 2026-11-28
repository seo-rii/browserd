import { KitesurfEngine, buildTree, handleInput, handlePage, sessionOf } from "@kitesurf/engine/embed";
import { createHooks, SESSION_PROFILE } from "./hooks.mjs";
import { sessionPage } from "./session-page.mjs";

export { DeniedOutbound, PageIsolateHost, PageScriptTail, SandboxOutbound, SpanSink } from "@kitesurf/engine/embed";
export { SessionEgress } from "./egress.mjs";

export default class BrowserdSession extends KitesurfEngine {
  host() {
    let lease;
    return {
      ...createHooks(admitted => { lease = admitted; }, SESSION_PROFILE),
      createCdpCommandExtension: env => sessionPage(sessionOf, handlePage, () => lease,
        grant => env.BROWSERD_POLICY.fixtureReadActive(grant.id, grant.instanceId, grant.generation), buildTree, handleInput),
    };
  }
}
