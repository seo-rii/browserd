# Draining the worker audit WAL

Set `BROWSERD_AUDIT_ARCHIVE_DIR` to an absolute private directory on a durable
archive filesystem. Use a separate 0700 directory owned by the service for each
worker WAL. Provision storage and retention independently. The worker leaves
the WAL untouched when the variable is absent. A low capacity warning starts
with less than 8 MiB free. The existing critical-event admission limit remains
in force when storage is unavailable.

Each zero-padded sequence number names a single-record BDAW file. The archive
must support hard links and file and directory synchronization. The exporter
publishes at most 128 entries per pass in order, syncs the directory, then
compacts the acknowledged prefix once. An interruption may leave hidden
staging files or an already published prefix. Exact files can be replayed.
A conflicting file stops export and retains the pending records. Investigate
the WAL identity and restore the original archive before retrying.

Keep published files immutable. Archive consumers should deduplicate event IDs
within a worker and retain the sequence for ordering. Read copies with
`AuditWal::open` and `pending`. Monitor archive space, export failures and the
low-capacity warning. Back up the WAL and archive together. After a restore,
preserve the sequence high-water mark and verify the next file before resuming.
