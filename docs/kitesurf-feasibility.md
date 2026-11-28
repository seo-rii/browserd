# Kitesurf feasibility baseline

The first candidate workload is a short-lived, single-page lookup on an approved origin. It opens a document, reads a specific field or captures a small image, and closes the session. This experiment uses a loopback server and synthetic data. The first proposed production target is an operator-owned Cloudflare Worker with Dynamic Workers and a private, per-session outbound policy binding. An on-premises deployment needs its own isolation and egress evidence.

## Reproduce the comparison

The [runtime manifest](../scripts/kitesurf/runtime.json) pins browserd, the candidate engine and the local V8 profile. Build the candidate from an upstream checkout with the pinned commit available. Use the printed image ID or inspected digest when recording a run. The stock CDP version response identifies Kitesurf but does not attest the build SHA. Reserve the port and use a dedicated instance for this experiment.

```sh
cd scripts/kitesurf
bash build-image.sh /path/to/kitesurf
revision=$(python3 -c 'import json; print(json.load(open("runtime.json"))["commit"])')
docker run --rm --network host -e KITESURF_HOST=127.0.0.1 -e KITESURF_NATIVE_EVAL=1 "browserd-kitesurf:$revision"
```

In another shell on the same Linux host, install the probe dependencies in a virtual environment and run both cases. Each run serves identical fixture bytes. The JSON records dependency skips and observed results. A failed or incomplete run exits nonzero.

```sh
cd scripts/kitesurf
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
revision=$(python -c 'import json; print(json.load(open("runtime.json"))["commit"])')
python probe.py --backend chromium --chromium-executable /path/to/chromium > chromium.json
python probe.py --backend kitesurf --endpoint ws://127.0.0.1:8787/devtools/browser \
  --image-revision "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "browserd-kitesurf:$revision")" > kitesurf.json
```

For a direct build with the pinned Bazel target and workerd package in the manifest, run the CDP probe with `--source-revision "$revision"`. The source report identifies the checkout used by the operator. Run the connectivity check separately against the same dedicated endpoint.

```sh
python session_loss.py --endpoint ws://127.0.0.1:8787/devtools/browser --source-revision "$revision"
```

## Observed behavior

| Local runtime | Public CDP checks | Evidence |
| --- | --- | --- |
| Sandboxed Chromium headless shell 158.0.8127.18 | 6/6 passed | [Chromium report](../scripts/kitesurf/evidence/chromium.json) |
| Kitesurf 2026.11.12, Linux amd64, native V8 | 6/6 passed | [Released image and digest](../scripts/kitesurf/evidence/kitesurf-2026.11.12.json) |
| Pinned Kitesurf `615b974`, Linux amd64, native V8 | 6/6 passed | [Source-built engine report](../scripts/kitesurf/evidence/kitesurf-615b974.json) |

All three sessions followed the redirect, mapped the named AX textbox to the intended DOM element, delivered text and its input event, rendered both expected colors in a 96×64 PNG, reloaded from the fixture server and removed the closed page from the target list. The runtimes assigned different backend node IDs. A new snapshot must issue references in the scope of its own document and connection.

The release used OCI revision `d430ad910f78719c9da460d932692d2b9e621775`. The candidate used the checked-out source at `615b974a367b8a1751893c2e569330a447c84f97`, Bazel 9.3.0, the upstream `//docker:engine` target and lockfile-pinned workerd 1.20261123.1. Both Kitesurf versions produced the same PNG digest for the fixture.

On a second connection to the candidate, the original page was absent from the target inventory and a fresh page had empty input. The first connection issued one synthetic effect. The destination counted one receipt before disconnect and still counted one after a 500 ms observation on the new connection. This measures a single disconnect scenario. Strict rejection of old handles by raw CDP remains unverified. Browserd must reject stale references using the issuing connection and document scope. [Reconnect measurement](../scripts/kitesurf/evidence/session-loss-pinned.json)

| Capability in this configuration | Status | Scope |
| --- | --- | --- |
| Navigation, reload, mapped AX field, clipped screenshot and target removal | Verified | Stock engine, trusted local fixture |
| Fixture text entry | Verified | Direct CDP observed the value and the input handler |
| Approved mutation, secret fill, production egress, positive reclamation | Unverified | Tenant admission stays closed pending these contracts |
| Popup login and full checkpoint restore | Unsupported in the initial browserd profile | Route workloads requiring these features to Chromium |

The local results support a read-only adapter experiment. Tenant routing, approved mutations and secret fill require separate host and production qualification.

For approved input, the pinned public embed exports `handleInput`. Its expected-document argument checks the target, navigation generation and active page-script instance. A browserd command extension would still have to bind that check to the tenant lease, frame, approved node and effect-start ledger entry. The direct fixture fill exercises none of those authority checks. Keep mutating capabilities disabled until the integration proves both pre-dispatch rejection and uncertain-result handling. [Pinned input guard](https://github.com/cloudflare/kitesurf/blob/615b974a367b8a1751893c2e569330a447c84f97/packages/engine/src/cdp/input.ts#L97-L135)

## Failure baseline

| Existing evidence at browserd 9154317 | Responsible component | Migration implication |
| --- | --- | --- |
| The executable-only Chromium smoke exited 133 when its ICU file was absent. Restoring the exact adjacent resources passed. | Chromium launch and packaging | A qualified Kitesurf runtime could remove this process/profile responsibility for migrated sessions. |
| Compound input could become uncertain after a landed mouse press (BRD-005). | Engine dispatch plus shared action ledger | Preserve the existing admission callback, effect-start record and terminal uncertainty across transport loss. |
| The 257th launch hit a 256-plan cap with terminal egress records retained. | Policy and quota accounting | Size and reclaim retained records independently of the engine. |
| The native journal reproduced cleanup ordering between egress revocation and abort; another full run lost its cleanup RPC after 675 cycles. | Lifecycle and recovery | Require independent positive reclamation evidence before capacity returns. |
| The latest full native run reported 192 completed cycles before a session-create backend error. | Cause unresolved | Keep the original failure visible until a matched workload isolates the cause. |

The original observations come from [REMEDIATION.md](../REMEDIATION.md). In the migration test stack, `double_click_release_failure_after_a_landed_press_is_outcome_unknown` injected a release failure after the first press and retained the uncertain outcome. The generation-scoped egress tests also passed for cancellation during revocation and revocation racing renewal. These regressions cover the existing Chromium and control-plane paths. Reproducing the native 192-cycle failure still requires its original kernel and workload configuration.

## Document-fenced input on the wrapped engine

Run `node services/kitesurf-host/fixture.mjs /path/to/pinned/kitesurf qualify-input`
with the prepared source build. Only this local mode includes the extra CDP
commands. They exercise the public embed `handleInput` guard with a saved
target and navigation generation, one fixed textbox and the synthetic value
`x`. The wrapper spends each observation token before dispatch.

On the pinned build the input changed the textbox and fired one input event.
Reusing the token produced zero additional events. Navigating again to the
same URL and using the previous document's observation left the new textbox
empty with zero events. The test checks the DOM after dispatch because the
engine may return an empty result.

A typed browserd action still needs a live node binding, ownership and lease
checks, an approval-ledger commit, cancellation handling and an uncertain
outcome when a dispatched action loses its response. This fixture qualifies
the document guard only. Secret fill and tenant input remain unverified.

## Qualification corpus

Use two independent fixture sessions when comparing engines. Choose synthetic values for every action. The entries below identify the result to observe and the boundary that owns it.

| Workflow | Scenarios and acceptance observations |
| --- | --- |
| Document lookup | 1. Redirect to an approved final URL and count both destination requests. 2. Match the expected title/text and resolve the named AX field to its DOM element. 3. Reload and observe a fresh request and reset document. |
| Capture | 4. Decode a clipped PNG, check dimensions and known color regions. 5. Enforce the existing artifact inspection, size and tenant-download rules. |
| Single-tab form | 6. Focus a node and fill it, checking both its value and its input handler. 7. Submit an owned test form once and count destination effects. 8. Replace the frame or document after approval and reject the stale ref before dispatch. |
| Connection loss and cancellation | 9. Cancel or expire the lease before commit and observe zero submissions. 10. Lose the response after submission, read the ledger again and observe one submission. 11. Reconnect and reject all references issued by the old connection generation. |
| Restricted navigation | 12. Authorize a top-level request and every redirect hop using the address actually dialed. 13. Account for iframe, script, style, fetch/XHR and worker requests by session at the destination. 14. Deny an unavailable policy binding and unsupported WebSocket upgrades with zero destination receipts. |
| Tenant isolation and secrets | 15. Open two tenants at the same origin and compare distinct cookie/storage markers. 16. Inspect browser outputs, artifacts and telemetry for the synthetic secret marker after an authorized secret fill. |
| Admission, recovery and drain | 17. Replay a create key across a flag change and recover the original engine and generation. 18. Lose the close response, keep capacity charged, and release it only after confirmed reclamation. |

Record every result per engine revision, runtime, workflow and fixture hash. Keep unsupported and unverified cases visible. Live popup authentication, long-lived sessions, files, viewer/IME and full checkpoint restore remain Chromium workloads. The local probe exercises part of this corpus. Production promotion also requires the fault cases, at least 1,000 planned repetitions across the corpus and the [existing 72-hour soak](../README.md#validation-gates). Record p95 latency, timeouts, uncertain effects, time to reclaim, resident CPU/memory and residual leases.

## Ownership and rollout

Moving an eligible workflow would transfer target creation, page-runtime initialization, DOM/AX production and rendering to the engine. Browserd would still own identity/fencing, policy, approvals, idempotency, secret and artifact custody and cleanup proof. Compare the actual adapter, host and transport code with the Chromium bootstrap paths that can be retired before expanding the workload set.

Route only newly admitted sessions after qualification. Stop new Kitesurf admissions to roll back. Drain sessions on their original engine, preserve unknown action outcomes and retain readers for every emitted record version. Chromium retirement depends on draining its sessions and deciding how long its checkpoints and rollback binaries must be retained.
