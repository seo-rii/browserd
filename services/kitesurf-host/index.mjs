import { KitesurfEngine, sessionOf } from "@kitesurf/engine/embed";
import { ENGINE_REVISION, HOST_PROFILE, createHooks } from "./hooks.mjs";

import { fixtureReader } from "./read-fixture.mjs";

export { DeniedOutbound, PageIsolateHost, PageScriptTail, SandboxOutbound, SpanSink } from "@kitesurf/engine/embed";
export { SessionEgress } from "./egress.mjs";

export default class BrowserdKitesurf extends KitesurfEngine {
  host() {
    let lease;
    return {
      ...createHooks(admitted => { lease = admitted; }),
      createCdpCommandExtension: env => fixtureReader(sessionOf, () => lease, ENGINE_REVISION, HOST_PROFILE,
        grant => env.BROWSERD_POLICY.fixtureReadActive(grant.id, grant.instanceId, grant.generation)),
    };
  }
}
