-- Audit forwarding (forward.rs): the last audit_events id sent to the SIEM. One row, created
-- the first time forwarding starts. Rows after last_id are the outbox.
CREATE TABLE audit_forward (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_id INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
