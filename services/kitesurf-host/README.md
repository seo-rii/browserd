# Kitesurf fixture host

This Worker admits native CDP clients on `/devtools/browser`. It gives each connection a workerd service binding scoped to the lease returned by a private policy service. The local runner accepts only Kitesurf commit `615b974a367b8a1751893c2e569330a447c84f97`, compatibility date `2026-09-11`, and the local fixture profile. The wrapper imports the engine through its [public embed module](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/embed.ts).

## Verify locally

From this directory, run the workerd hook and private RPC contract test.

```sh
workerd test --no-verbose test.capnp
```

The contract checks two concurrent admissions, spent tickets, expiry, revocation, policy failures and delayed decisions, redirect decisions, unsupported methods and destination receipts. It uses the real workerd service-binding transport and simulated session claims. It can run before building Kitesurf.

For a browser result, prepare a dedicated checkout with Node 24.22+, pnpm 9.15.4 and Bazelisk installed as `bazel`. Use a fresh build of the pinned tree. Upstream stages generated Wasm, renderer bundles and assets into the checkout. [Build requirements](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/README.md)

```sh
git -C "$KITESURF_SOURCE" checkout --detach 615b974a367b8a1751893c2e569330a447c84f97
pnpm --dir "$KITESURF_SOURCE" install --frozen-lockfile
pnpm --dir "$KITESURF_SOURCE" run build
node fixture.mjs "$KITESURF_SOURCE" qualify
```

`qualify` starts two Workers on loopback, authenticates a CDP client, creates a target and checks the main document, applied stylesheet, executed script, iframe text, and distinct responses to page fetch and XMLHttpRequest. Each required resource must have a policy-forward and private destination receipt carrying the admitted lease. A simulated page-fetch policy outage and a denied redirect hop must both register a policy denial and zero matching destination receipts. The run prints bounded receipts and the observed DOM values, closes the target and stops Wrangler. Two concurrent authenticated connections then visit the same storage fixture origin. Each writes and reads a synthetic cookie and localStorage value while the fixture checks the destination receipts for both leases. The dedicated-worker result is reported separately. It is marked observed only when its script and nested fetch have matching receipts and the page receives the expected worker message. `serve` leaves this fixture running on port 8787 for manual CDP sessions using the single-use test tickets `a` and `b`. The fixture implements its document and redirect in memory. Its fixture and receipt routes are for trusted local tests.

To produce the host bundle in an existing empty directory, run `node fixture.mjs "$KITESURF_SOURCE" bundle "$OUTPUT_DIRECTORY"`. This uses Wrangler's dry-run bundler. The temporary entry module is placed inside the pinned engine package so that its workspace-only dependencies resolve.

## Pinned local observations

On 2026-11-28 the fixture ran against the source revision above with Node 24.22.1 and workerd 1.20261123.1. The hook contract and the authenticated CDP resource checks passed. The main document, applied 17px padding, executed script, iframe text, fetch and XHR responses were visible in the page. A dedicated worker loaded its script, fetched its response and sent the expected message to the page.

For that run the private fixture recorded ten forwards and ten matching destination visits for the admitted lease, including two requests for the iframe. The simulated policy outage and the redirect to the denied origin each recorded one denial and zero destination visits. The target closed successfully.

In the two-connection check, each cookie jar and localStorage started empty. Both connections immediately read back their own writes. The first connection retained both of its values after the second wrote distinct values at the same origin. The fixture recorded one forward and one destination visit for the storage document on each lease. Physical isolate reclamation, WebSocket egress, production DNS/IP policy and hosted isolation remain unverified.

## Private policy contract

The host sends the admission ticket and the fixed engine revision and profile to `BROWSERD_POLICY.claim(ticket, revision, profile)`. The service must atomically consume a ticket scoped to a tenant, session, owner fence and connection generation. It returns `null` to deny or an opaque `{id, generation, expiresAt}` lease with a millisecond Unix deadline. An expired, malformed or unavailable claim fails admission. The generation is a positive u64 in canonical decimal string form. A claim can complete after the client times out. On expiry the issuer stops new network work; it retains the capacity charge until it can establish that the engine did not start or its resources were reclaimed.

The host gives the engine a loopback `SessionEgress` service binding through `EngineHost.egress`. For a GET or HEAD, that binding calls `BROWSERD_POLICY.forward(id, generation, request, deadline)`. The lease ID travels as a private RPC argument. The service must recheck ownership, revocation and the absolute deadline immediately before transport, apply DNS/IP policy at connect time and return one HTTP hop with manual redirects. Admission has a five-second deadline. Each hop has at most ten seconds and must complete within its lease. The host rejects WebSocket upgrades and other methods before reaching the bridge.

The included policy service is an in-memory, loopback fixture. Production requires the browserd lease and egress bridge, verified isolation and cleanup evidence. The fixture exercises host boundaries and cannot establish Chromium parity, client-disconnect cleanup or safe production DNS handling. Browserd routing and capabilities require separate qualification.

## Worker read qualification

The local `KitesurfReadFixtureFactory` accepts one preassigned tenant, session, ownership fence and host lease. It opens the operator fixture at `https://fixture.browserd.test/worker-read` during preparation. After the worker's typed approval callback, the host reads URL, title or bounded document-element HTML from the pinned main document. Navigation, a different attached session, lease expiry or a retired pin rejects the read. The inspection response carries the public resource identifier `leaseId`. The host keeps the private `id` credential inside its policy binding and redacts status-service errors. The worker's tenant admission gate still rejects Kitesurf.

Run the host guard tests with `node --test services/kitesurf-host/test/read-fixture.test.mjs`. To exercise the worker router against the pinned engine, start a fresh fixture with the existing `serve` command, then run the following on the same machine. The fixture grants its local `reader` ticket once per process.

```sh
BROWSERD_KITESURF_READ_ENDPOINT=127.0.0.1:8787 \
  cargo test --locked -p browser-worker --test kitesurf_read_fixture -- --ignored
```

## Production lifecycle gate

The host forwards the public embed `session_end` event to the private policy service as
`endConnection(id, generation, engineConnectionId)`. The service revokes outbound
access for the matching generation and retains its capacity charge. An absent
or late notification leaves the independent lease deadline and revocation checks
in force. The local qualification requires two distinct ended connections and
two retained capacity charges after disconnect.
The pinned session implementation emits its end event before scheduling isolate
retirement. The retirement path increments the kill counter on both resolution and
rejection. Browserd releases a slot when the session lifecycle reports successful
termination. The fixture therefore cannot be registered as a production shard
factory. A production host must identify the exact lease and generation and prove
reclamation, or keep the tenant's capacity charged while cleanup is unresolved.
Exercise close-response loss and delayed retirement with the same lease before
allowing a read-only tenant session. [Kitesurf session disposal](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/cdp/connection.ts#L408-L470), [isolate retirement](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/cdp/page-script-generation.ts#L53-L66), [browserd route closure](https://github.com/seo-rii/browserd/blob/91543171528958136617a7f0814342b9963bd9fe/bins/browser-worker/src/session_shard_router.rs).

### Dedicated local process qualification

The Linux x86-64 worker includes an opt-in qualification lifecycle for a disposable per-lease workerd. The fixture verifies the executable SHA-256 from the [runtime manifest](../../scripts/kitesurf/runtime.json) and executes a sealed copy with a fixed configuration on a private Unix socket. Its embedded worker creates a dynamic isolate and returns a known readiness value. Each process has its own lease, engine instance and generation. Termination requests a stop. A subsequent successful reap of the original owned child provides the reclamation receipt. A second live process on its own lease continues serving.

Run the live proof from the repository root with the upstream Linux executable from the pinned npm tarball.

```sh
BROWSERD_KITESURF_WORKERD=/path/to/workerd cargo test --locked -p browser-worker --lib \
  kitesurf_local_reclamation::tests::reaping_a_dedicated_workerd_confirms_only_its_own_lease -- --ignored --exact
```

The `local-kitesurf-qualification` Cargo feature exposes this lifecycle to local qualification callers. It is outside the production factory. The receipt covers the single process and in-process isolates of this fixed fixture. The supervisor holds its original child handle in memory. If that handle is lost, cleanup becomes unresolved and capacity must stay charged. Cloudflare-hosted sessions still require a platform-specific authority.
