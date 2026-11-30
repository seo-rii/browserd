using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "fixture", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "fixture.mjs", esModule = embed "fixture.mjs")],
      bindings = [(name = "LOADER", workerLoader = ())],
    )),
  ],
  sockets = [(name = "fixture", http = (), service = "fixture")],
);
