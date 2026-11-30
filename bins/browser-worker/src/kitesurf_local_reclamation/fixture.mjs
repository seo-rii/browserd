// The local launcher supplies only a private Unix socket and this fixed module.
export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== "/ready") return new Response(null, {status: 404});
    const worker = env.LOADER.load({
      compatibilityDate: "2026-09-11",
      mainModule: "child.js",
      globalOutbound: null,
      modules: { "child.js": "export default {fetch() { return new Response('fixture isolate ready'); }}" },
    });
    return worker.getEntrypoint().fetch("https://fixture.invalid/");
  },
};
