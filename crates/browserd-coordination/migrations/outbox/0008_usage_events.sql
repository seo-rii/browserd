-- Count observed outcomes only. No payload, URL, principal or proposed action.
-- The resource identity survives event retries and notification retention.
CREATE TABLE browserd_usage_event (
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    dimension TEXT NOT NULL CHECK (dimension IN ('session_ready','action_terminal')),
    resource_id UUID NOT NULL,
    first_event_id UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id,session_id,dimension,resource_id)
);
CREATE INDEX browserd_usage_by_time ON browserd_usage_event (tenant_id,occurred_at,dimension);

CREATE VIEW browserd_outbox_usage AS
SELECT tenant_id,session_id,CASE WHEN action_id IS NULL THEN 'session_ready' ELSE 'action_terminal' END AS dimension,
       COALESCE(action_id,session_id) AS resource_id,event_id AS first_event_id,created_at AS occurred_at,tenant_seq
FROM browserd_event_outbox
WHERE kind='action_terminal'
   OR (kind='action_state_changed' AND state_summary->>'state' IN
       ('succeeded','failed_known','cancelled_before_dispatch','cancelled_confirmed','outcome_unknown'))
   OR (kind='session_lifecycle_changed' AND state_summary->>'state'='ready');

-- Freeze the backfill boundary for writers during this migration.
LOCK TABLE browserd_event_outbox IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO browserd_usage_event
SELECT tenant_id,session_id,dimension,resource_id,first_event_id,occurred_at
FROM browserd_outbox_usage ORDER BY tenant_id,tenant_seq ON CONFLICT DO NOTHING;

CREATE FUNCTION browserd_record_usage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO browserd_usage_event
    SELECT tenant_id,session_id,dimension,resource_id,first_event_id,occurred_at
    FROM browserd_outbox_usage WHERE tenant_id=NEW.tenant_id AND tenant_seq=NEW.tenant_seq
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END $$;

CREATE TRIGGER browserd_usage_on_event AFTER INSERT ON browserd_event_outbox
    FOR EACH ROW WHEN (NEW.kind IN ('action_terminal','action_state_changed','session_lifecycle_changed'))
    EXECUTE FUNCTION browserd_record_usage();
