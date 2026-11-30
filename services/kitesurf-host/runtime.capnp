using Workerd = import "/workerd/workerd.capnp";
using Engine = import "engine-modules.capnp";

const config :Workerd.Config = (
  services = [
    (name = "engine", worker = (
      modules = Engine.modules,
      compatibilityDate = "2026-09-11",
      compatibilityFlags = ["global_fetch_strictly_public"],
      bindings = [
        (name = "KITESURF_ENV", text = "local"),
        (name = "KITESURF_VERSION", text = Engine.revision),
        (name = "LOADER", workerLoader = ()),
        (name = "FONT_ASSETS", service = (name = "assets", entrypoint = "AssetWorker")),
        (name = "BROWSERD_POLICY", service = (name = "policy", entrypoint = "Policy")),
      ],
    )),
    (name = "assets", assets = (path = "public", compatibilityDate = "2026-09-11")),
    (name = "policy", worker = (
      modules = [(name = "policy-service.mjs", esModule = embed "policy-service.mjs")],
      compatibilityDate = "2026-09-11",
      bindings = [(name = "BROWSERD_EGRESS", service = "broker")],
    )),
    (name = "broker", external = (http = ())),
    # workerd routes global fetch and connect through the service named internet.
    # The broker binding above is the sole network transport.
    (name = "internet", worker = (
      modules = [(name = "deny.mjs", esModule = "export default {fetch() { return Response.error(); }};")],
      compatibilityDate = "2026-09-11",
    )),
  ],
  sockets = [(name = "engine", http = (), service = "engine")],
);
