-- sqlite: 0198_task_work_evidence_index.sql
CREATE INDEX IF NOT EXISTS work_t1_evidence_confirmed_task ON work_t1_evidence(
    tenant_id,
    (payload_json::jsonb->'reference'->>'workspaceId'),
    (payload_json::jsonb->'reference'->>'noteId'),
    record_sequence
) WHERE record_kind='confirmed-plan';
