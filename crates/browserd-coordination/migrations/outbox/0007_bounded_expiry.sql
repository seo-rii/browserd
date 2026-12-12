-- Remember logical expiry across a clock regression while a backlog drains.
ALTER TABLE browserd_event_outbox_cursor ADD COLUMN expired_through TIMESTAMPTZ;
-- The notification import migrator creates the COALESCE retention index.
