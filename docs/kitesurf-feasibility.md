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

## Observed behavior

| Local runtime | Public CDP checks | Evidence |
| --- | --- | --- |
| Sandboxed Chromium headless shell 158.0.8127.18 | 6/6 passed | [Chromium report](../scripts/kitesurf/evidence/chromium.json) |
| Kitesurf 2026.11.12, Linux amd64, native V8 | 6/6 passed | [Kitesurf report with OCI digest and revision](../scripts/kitesurf/evidence/kitesurf-2026.11.12.json) |

Both sessions followed the redirect, mapped the named AX textbox to the intended DOM element, delivered text and its input event, rendered both expected colors in a 96×64 PNG, reloaded from the fixture server and removed the closed page from the target list. The runtimes assigned different backend node IDs. A new snapshot must issue references in the scope of its own document and connection.

The tested OCI revision is `d430ad910f78719c9da460d932692d2b9e621775`. Its image is suitable for a separately pinned feasibility measurement. The candidate host uses a later embed interface at `615b974a367b8a1751893c2e569330a447c84f97`. The release result leaves the candidate unverified. The fixture fill used synthetic text directly over CDP and does not establish an atomic approval boundary. Proceed with a read-only adapter experiment. Keep tenant routing, approved mutations and secret fill gated on the host and production qualification.

## Failure baseline

| Existing evidence at browserd 9154317 | Responsible component | Migration implication |
| --- | --- | --- |
| The executable-only Chromium smoke exited 133 when its ICU file was absent. Restoring the exact adjacent resources passed. | Chromium launch and packaging | A qualified Kitesurf runtime could remove this process/profile responsibility for migrated sessions. |
| Compound input could become uncertain after a landed mouse press (BRD-005). | Engine dispatch plus shared action ledger | Preserve the existing admission callback, effect-start record and terminal uncertainty across transport loss. |
| The 257th launch hit a 256-plan cap with terminal egress records retained. | Policy and quota accounting | Size and reclaim retained records independently of the engine. |
| The native journal reproduced cleanup ordering between egress revocation and abort; another full run lost its cleanup RPC after 675 cycles. | Lifecycle and recovery | Require independent positive reclamation evidence before capacity returns. |
| The latest full native run reported 192 completed cycles before a session-create backend error. | Cause unresolved | Keep the original failure visible until a matched workload isolates the cause. |

These are historical observations recorded in [REMEDIATION.md](../REMEDIATION.md). The HTML probe below measures public CDP behavior. It does not reproduce native lifecycle stress.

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
