import { KitesurfEngine } from "@kitesurf/engine/embed";
import { createHooks } from "./hooks.mjs";

export { DeniedOutbound, PageIsolateHost, PageScriptTail, SandboxOutbound, SpanSink } from "@kitesurf/engine/embed";
export { SessionEgress } from "./egress.mjs";

export default class BrowserdKitesurf extends KitesurfEngine {
  host() {
    return createHooks();
  }
}
