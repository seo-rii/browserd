-- Use retained approval notifications as routing hints. The worker still
-- validates the exact session, approval, tenant and placement on every call.
CREATE INDEX browserd_approval_route ON browserd_event_outbox
    (tenant_id, (state_summary->>'approval_id'), session_id)
    WHERE kind='action_approval_required';
CREATE INDEX browserd_decision_route ON browserd_event_outbox
    (tenant_id, approval_id, session_id)
    WHERE kind='approval_decided';
