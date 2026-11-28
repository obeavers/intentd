-- The owner index serves admissions and contributions, not confirmed plans.
-- Seek directly within the historical task's confirmations in ledger order.
CREATE INDEX work_t1_evidence_confirmed_task ON work_t1_evidence(
    json_extract(payload_json,'$.reference.workspaceId'),
    json_extract(payload_json,'$.reference.noteId'),
    record_sequence
) WHERE record_kind='confirmed-plan';
