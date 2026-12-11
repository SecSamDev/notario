-- Tamper-evident audit log (audit.rs). Each event's hash is SHA-256 over the previous event's
-- hash and the event itself, so changing or deleting a row breaks every hash after it.
-- Events written before this migration get theirs the next time the log is written to.
ALTER TABLE audit_events ADD COLUMN hash TEXT;
CREATE INDEX audit_unhashed ON audit_events(id) WHERE hash IS NULL;

-- The start of the chain: the event before the oldest one kept (retention deletes from the
-- front), or 0 and all zeros. Also the last verification's result.
CREATE TABLE audit_chain (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    anchor_id       INTEGER NOT NULL,
    anchor_hash     TEXT NOT NULL,
    verified_at     INTEGER,
    verified_ok     INTEGER,
    verified_detail TEXT
);
INSERT INTO audit_chain (id, anchor_id, anchor_hash)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');

-- Hourly checkpoints: the head of the chain, timestamped by Notario's own TSA when it has one,
-- and forwarded to the SIEM as an audit.checkpoint event.
CREATE TABLE audit_checkpoints (
    id            INTEGER PRIMARY KEY,
    created_at    INTEGER NOT NULL,
    last_event_id INTEGER NOT NULL,
    head_hash     TEXT NOT NULL,
    tst           BLOB
);
