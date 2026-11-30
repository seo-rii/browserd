// Installed only by the local qualify-input command. All input bytes and the
// destination are fixed by this test. Each socket owns its own observation.
import { handleInput, sessionOf } from "@kitesurf/engine/embed";
import BrowserdKitesurf from "./index.mjs";
export * from "./index.mjs";

export default class InputFixture extends BrowserdKitesurf {
  host() {
    const hooks = super.host();
    let observation;
    return {
      ...hooks,
      createCdpCommandExtension(env) {
        const read = hooks.createCdpCommandExtension(env);
        return async (ctx, req) => {
          if (!["Kitesurf.observeInputFixture", "Kitesurf.applyInputFixture"].includes(req.method)) {
            return read(ctx, req);
          }
          const target = [...ctx.browser.targets.values()].find(t => t.sessions.has(req.sessionId));
          if (!target || target.url !== "https://fixture.browserd.test/guarded-input") {
            throw new Error("unknown input fixture");
          }
          if (req.method === "Kitesurf.observeInputFixture") {
            if (!sessionOf(ctx, target).isLive()) throw new Error("fixture document not live");
            observation = {
              targetId: target.targetId, generation: target.navigateGeneration,
              sessionId: req.sessionId, token: crypto.randomUUID(),
            };
            return { handled: true, result: { token: observation.token } };
          }
          const saved = observation;
          if (!saved || saved.token !== req.params?.token || saved.sessionId !== req.sessionId) {
            throw new Error("unknown fixture observation");
          }
          observation = undefined;
          await handleInput(ctx, {
            id: req.id, sessionId: req.sessionId, method: "Input.insertText", params: { text: "x" },
          }, { targetId: saved.targetId, generation: saved.generation });
          return { handled: true, result: {} };
        };
      },
    };
  }
}
