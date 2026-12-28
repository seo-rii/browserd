# Kitesurf session host

The host accepts browserd CDP connections on `/devtools/browser`. Each connection presents a single-use ticket issued by browserd's egress broker. The host imports the engine through its [public embed module](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/embed.ts).

## Build and configure the self-hosted runtime

The single-host release includes the engine and host assets under `$BROWSERD_RELEASE_ROOT/kitesurf`. The packaged worker launcher uses these paths automatically.

To build the bundle for a release on Linux x86-64, use Node 24.22+, pnpm 9.15.4 and Bazelisk installed as `bazel`. Prepare a checkout at browserd's pinned engine revision, apply browserd's locale, screenshot, wheel dispatch, navigation and initial blank-page patches and build the runtime from the browserd repository root. The output path must be new. [Upstream build requirements](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/README.md)

```sh
git -C "$KITESURF_SOURCE" checkout --detach 615b974a367b8a1751893c2e569330a447c84f97
for patch in "$PWD/scripts/kitesurf/session-locale.patch" "$PWD/scripts/kitesurf/session-raster.patch" "$PWD/scripts/kitesurf/session-wheel.patch" "$PWD/scripts/kitesurf/session-navigation.patch" "$PWD/scripts/kitesurf/session-blank.patch"; do
  git -C "$KITESURF_SOURCE" apply --reverse --check "$patch" 2>/dev/null ||
    git -C "$KITESURF_SOURCE" apply "$patch" || exit 1
done
pnpm --dir "$KITESURF_SOURCE" install --frozen-lockfile
pnpm --dir "$KITESURF_SOURCE" run build
node scripts/kitesurf/build-runtime.mjs "$KITESURF_SOURCE" "$KITESURF_OUTPUT"
```

Pass the output directory to `scripts/package_release.py --kitesurf-runtime "$KITESURF_OUTPUT"` when assembling the release archive. The packager matches the prepared bundle to this release's host sources, build recipe and engine patches. Rebuild an older bundle that lacks this fingerprint, or when any of those inputs change.

For a standalone installation, copy the whole output directory to the worker host. It contains the pinned workerd executable and a `host/` directory with the session worker, renderer, Wasm modules, fonts and private policy service. The standalone worker binary defaults to `/opt/browserd/kitesurf`. For another location, configure `browser-worker` with absolute paths readable by its service account.

| Variable | Value |
| --- | --- |
| `BROWSERD_KITESURF_WORKERD` | Workerd executable, default `/opt/browserd/kitesurf/workerd` |
| `BROWSERD_KITESURF_CONFIG` | Workerd config, default `/opt/browserd/kitesurf/host/runtime.capnp` |
| `BROWSERD_KITESURF_BROKER` | Loopback address and port of browser-egressd. Defaults to the configured egress control listener or `127.0.0.1:9081` |
| `BROWSERD_KITESURF_TOKEN_FILE` | Optional mode-0600 credential file outside the host bundle. Defaults to the existing `BROWSERD_EGRESS_WORKER_TOKEN` credential |

Korean sessions use the host time zone database entry at `/usr/share/zoneinfo/Asia/Seoul` and the ICU data in the pinned workerd executable.

Each session runs workerd inside a network namespace created by bubblewrap. The worker requires Linux user namespaces and `/usr/bin/bwrap`. The browser-worker systemd unit delegates the cgroup v2 CPU, memory and PID controllers. With another service manager, set `BROWSERD_KITESURF_CGROUP_ROOT` to a writable subtree with those controllers delegated. The worker applies the configured browserd sandbox limits to each session process. It mounts `host/` read-only as `/bundle` and starts workerd there. CDP and the private egress broker use Unix sockets. The engine reads its static assets locally and sends origin traffic through the session's private policy binding. See the [broker setup and protocol](private-policy.md).

### Kitesurf-only workers

Set `BROWSERD_WORKER_BACKENDS=kitesurf` in the worker environment. The default `mixed` mode serves both engines. For systemd, install `deploy/systemd/kitesurf-only/browser-worker.service` as `browser-worker.service` in place of the mixed unit. It uses the same state and socket paths and depends directly on `browser-egressd`. Keep the ordinary worker cgroup, journal, Redis safety and egress configuration. Chromium files, the Chromium shared-context policy and sandboxd are unnecessary on this host.

To provision a host without Chromium files, verify the release archive in staging and copy its `kitesurf/`, `bin/browser-worker`, `bin/browser-egressd`, and worker/egress units and startup helpers to the same relative paths in the release root. Unset `BROWSERD_SHARED_CONTEXT_POLICY_FILE` when reusing a mixed worker's environment.

Upgrade the gateway and coordinators before adding a Kitesurf-only worker, so placement reads its backend-specific capacity receipt. If a fleet profile specifies `backend`, its resource budget applies only to that engine. Profiles without this field can serve both engines.

In a fleet, set `version` to 2 in this worker's admission policy and use `{"backend":"kitesurf","engine_revision":"615b974a367b8a1751893c2e569330a447c84f97"}` for `artifact_identity`. Configure its egress digest, capacity and budgets as usual. Its capacity receipt advertises Kitesurf and its sessions use dedicated processes. A direct single-worker gateway must send only Kitesurf sessions to this worker. Use a mixed worker for Chromium requests.

## Test the packaged session runtime

After building the bundle, run this command from the browserd repository root on Linux with Node 24.22+ and the workspace Rust toolchain.

```sh
bash scripts/kitesurf/test-runtime.sh "$KITESURF_OUTPUT"
```

This runs the workerd hook tests, the CDP session suite and the Rust backend test. Each session gets a fresh workerd process, a one-use ticket and private Unix sockets. A local broker serves deterministic pages from memory. The engine, policy worker, browserd host and Rust client use their real protocols. The broker fixture does not exercise production networking, DNS or kernel isolation.

The suite covers document and node reads, navigation, stale references, input, screenshots and revocation. The Rust test keeps one tab open across a 204 response and an oversized attribute read, then verifies that the tab still handles commands. These tests require a built bundle and run separately from the default host unit tests.

## Local fixtures

From this directory, run the workerd hook and private RPC contract test.

```sh
workerd test --no-verbose test.capnp
```

The contract checks two concurrent admissions, spent tickets, expiry, revocation, policy failures and delayed decisions, redirect decisions, unsupported methods and destination receipts. It uses the real workerd service-binding transport and simulated session claims. It can run before building Kitesurf.

To run the browser fixture against the prepared source, use the local runner.

```sh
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

The local runner uses an in-memory loopback policy. The packaged session host uses the browser-egressd broker.

## Worker read qualification

The local `KitesurfReadFixtureFactory` accepts one preassigned tenant, session, ownership fence and host lease. It opens the operator fixture at `https://fixture.browserd.test/worker-read` during preparation. After the worker's typed approval callback, the host reads URL, title or bounded document-element HTML from the pinned main document. Navigation, a different attached session, lease expiry or a retired pin rejects the read. The inspection response carries the public resource identifier `leaseId`. The host keeps the private `id` credential inside its policy binding and redacts status-service errors.

Run the host guard tests with `node --test services/kitesurf-host/test/read-fixture.test.mjs`. To exercise the worker router against the pinned engine, start a fresh fixture with the existing `serve` command, then run the following on the same machine. The fixture grants its local `reader` ticket once per process.

```sh
BROWSERD_KITESURF_READ_ENDPOINT=127.0.0.1:8787 \
  cargo test --locked -p browser-worker --test kitesurf_read_fixture -- --ignored
```

## Session lifecycle

The host forwards the public embed `session_end` event to the private policy service as `endConnection(id, generation, engineConnectionId)`. The service revokes outbound access for the matching generation. The worker owns the process and keeps the session's capacity charged until it reaps the child. [Kitesurf session disposal](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/cdp/connection.ts#L408-L470)

### Dedicated local process qualification

The Linux x86-64 worker includes an opt-in qualification lifecycle for a disposable per-lease workerd. The fixture verifies the executable SHA-256 from the [runtime manifest](../../scripts/kitesurf/runtime.json) and executes a sealed copy with a fixed configuration on a private Unix socket. Its embedded worker creates a dynamic isolate and returns a known readiness value. Each process has its own lease, engine instance and generation. Termination requests a stop. A subsequent successful reap of the original owned child provides the reclamation receipt. A second live process on its own lease continues serving.

Run the live proof from the repository root with the upstream Linux executable from the pinned npm tarball.

```sh
BROWSERD_KITESURF_WORKERD=/path/to/workerd cargo test --locked -p browser-worker --lib \
  kitesurf_local_reclamation::tests::reaping_a_dedicated_workerd_confirms_only_its_own_lease -- --ignored --exact
```

The `local-kitesurf-qualification` Cargo feature exposes this lifecycle to local qualification callers. It is outside the production factory. The receipt covers the single process and in-process isolates of this fixed fixture. The supervisor holds its original child handle in memory. If that handle is lost, cleanup becomes unresolved and capacity must stay charged. Cloudflare-hosted sessions still require a platform-specific authority.
