-- Remember logical expiry across a clock regression while a backlog drains.
ALTER TABLE browserd_event_outbox_cursor ADD COLUMN expired_through TIMESTAMPTZ;
CREATE INDEX browserd_event_outbox_expiry_idx ON browserd_event_outbox
    (tenant_id, COALESCE(retention_started_at, created_at), tenant_seq);
