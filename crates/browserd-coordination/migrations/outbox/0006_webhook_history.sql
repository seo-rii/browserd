-- Run under the webhook migrator with v5 writers stopped. A missing receipt
-- or a missing payload must abort migration rather than erase retry evidence.
ALTER TABLE browserd_webhook_ack_payload ADD COLUMN receipt_json TEXT;
UPDATE browserd_webhook_ack_payload p SET receipt_json = a.record::text
FROM browserd_webhook_authority s
CROSS JOIN LATERAL jsonb_array_elements(s.state_json::jsonb->'acknowledged') a(record)
WHERE p.tenant_id = s.tenant_id AND p.attempt_id = (a.record->>'attempt_id')::uuid;
ALTER TABLE browserd_webhook_ack_payload ALTER COLUMN receipt_json SET NOT NULL;
DO $$
BEGIN
    IF EXISTS (SELECT FROM browserd_webhook_authority s
               WHERE jsonb_array_length(s.state_json::jsonb->'acknowledged') <>
                 (SELECT count(*) FROM browserd_webhook_ack_payload p WHERE p.tenant_id=s.tenant_id)) THEN
        RAISE EXCEPTION 'webhook payload and receipt count mismatch';
    END IF;
END $$;
CREATE INDEX browserd_webhook_ack_expiry ON browserd_webhook_ack_payload (tenant_id,expires_at,attempt_id);
CREATE TABLE browserd_webhook_clock (
    tenant_id UUID PRIMARY KEY REFERENCES browserd_webhook_authority(tenant_id),
    observed_at TIMESTAMPTZ NOT NULL,
    archived_bytes BIGINT NOT NULL DEFAULT 0 CHECK (archived_bytes >= 0)
);
INSERT INTO browserd_webhook_clock(tenant_id,observed_at,archived_bytes)
SELECT s.tenant_id, (s.state_json::jsonb->>'floor')::timestamptz,
       COALESCE((SELECT sum(octet_length(p.payload)) FROM browserd_webhook_ack_payload p WHERE p.tenant_id=s.tenant_id),0)
FROM browserd_webhook_authority s;
UPDATE browserd_webhook_authority SET state_json=(state_json::jsonb-'acknowledged')::text;
UPDATE browserd_webhook_namespace SET endpoint_count=(
    SELECT count(*) FROM browserd_webhook_authority
    WHERE state_json::jsonb#>>'{endpoint,status}' IN ('active','suspended')
);
