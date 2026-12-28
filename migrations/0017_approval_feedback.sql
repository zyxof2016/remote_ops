-- Approval feedback is visible to the same readers as the request.
-- Historical decisions remain unchanged. Do not infer results from ticket text.
ALTER TABLE ops.approvals
    ADD COLUMN review_note text,
    ADD COLUMN revocation_note text,
    ADD COLUMN result_id ops.ref_id;
