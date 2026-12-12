# Fleet recovery and upgrades

## Client behavior

A managed session create records the accepted operation and queues its admission
before contacting a worker. Poll the returned operation until it reaches a terminal
state. Retry with the same idempotency key and body when the response is lost.
Admissions retain their original creation time and deadline. A deadline can end
a request that Redis confirms was never registered. An existing reservation
continues through the reservation state machine.

In single-worker mode a later dispatch owner can recover an existing create
receipt after the admission deadline. It queries the worker with the original
operation and request identity. An unavailable or missing receipt leaves the
outcome uncertain and cannot trigger a new creation after the deadline.

A replay of a retained action checks tenant, session, idempotency key, request
hash and incarnation. Once a session has a confirmed terminal placement, an
operator can annotate an uncertain action without contacting the browser. The
initial outcome remains part of the audit record.

## Scheduling and maintenance

The observer schedules at most 32 probes every 500 ms, with up to 64 outstanding
probes and one in flight per worker. A full 256-peer cycle takes four seconds
when probes complete within a tick. Readiness uses the union of fresh, ready,
non-draining observations across pages. Probe duration, slow storage and
worker unavailability can reduce coverage within the six-second freshness window.

The scheduler advances up to eight rounds per tick under pending demand. A
weight-one tenant with one eligible cost-64 head can progress in eight ticks.
The create reconciliation scan rotates pages of up to 64 operations, including
work recovered after a gateway restart. Its timer runs separately from the
database and worker health probes and event recovery.

The three-second lease task visits up to 64 active or closing placements per
pass. Queued creates and released history do not occupy these slots. A recent
successful renewal of the same lease revision can be reused for half of the
30-second lease. Authority is revalidated with the provider even when the worker
RPC is skipped. The maintenance report includes renewals, coalesced checks,
failed renewals, imminent expiry and close failures. Monitor the degraded-pass
log and size live admission limits for the time required to revisit all live
placements under real RPC latency.

A separate cleanup pass retries positive acknowledgement of released reservations
using their worker, boot, operation, reservation, nonce and debit identities.
If a gateway stops after recording a worker receipt but before arming a create,
provider expiry queues this same acknowledgement. The worker may still reject
it until its local reservation expires. A lost first receipt leaves no recorded
worker nonce, so the gateway cannot acknowledge that token by inference.
This process survives gateway restart and can complete after PostgreSQL purges the
create body. Terminal admissions with outstanding projection or cleanup work stay
retained. After the configured retention interval, bounded reclamation returns
admission quota and removes the retired session from the directory. Compact
operation identity guards remain to reject delayed requests for the same admission.

## Upgrade considerations

Deploy compatible worker binaries before gateways. The new worker requests
`InspectCreateSession` and `AckSessionCleanup` are additive. Older workers cannot
answer these requests. Avoid running old and new gateway writers concurrently
on the same managed Redis namespace. New writers maintain placement, lease,
cleanup and retention indexes together with their admission changes. Admission
records can contain additional fields that older strict decoders reject.

New admissions keep the session listing fields in Redis for the lifetime of the
directory entry. Legacy admissions still need the PostgreSQL create operation to
reconstruct those fields. The index migration cannot restore a request that has
already been purged. Keep the original create operation available through the
active session and its close, as worker token reconstruction for renewal and
close also uses that request. The compact cleanup acknowledgement can be sent
after the original operation expires.

On first connection to an existing namespace, the gateway walks retained
admissions in revision-checked batches of 64 to populate the indexes. It
persists the migration cursor after each batch. Allow extra startup time for
large retained catalogs. Existing terminal rows acquire a conservative new
retention window and can produce idempotent cleanup retries. Account for the
remaining compact identity records when estimating long-term Redis storage.
