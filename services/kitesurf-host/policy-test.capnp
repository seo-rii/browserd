using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "contract", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "test.mjs", esModule = embed "test/policy-contract.mjs")],
      bindings = [(name = "POLICY", service = (name = "policy", entrypoint = "Policy"))],
    )),
    (name = "policy", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "policy.mjs", esModule = embed "policy-service.mjs")],
      bindings = [(name = "BROWSERD_EGRESS", service = (name = "contract", entrypoint = "Native"))],
    )),
  ],
);
