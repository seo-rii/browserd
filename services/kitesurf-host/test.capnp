using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "contract", worker = (
      compatibilityDate = "2026-09-11",
      modules = [
        (name = "contract.mjs", esModule = embed "test/contract.mjs"),
        (name = "hooks.mjs", esModule = embed "hooks.mjs"),
        (name = "egress.mjs", esModule = embed "egress.mjs"),
      ],
      bindings = [
        (name = "BROWSERD_POLICY", service = (name = "fixtures", entrypoint = "Policy")),
        (name = "DEST", service = (name = "fixtures", entrypoint = "Destination")),
      ],
    )),
    (name = "fixtures", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "fixture.mjs", esModule = embed "test/fixture.mjs")],
    )),
  ],
);
