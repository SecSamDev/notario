-- Certificates from other CAs (external.rs): found by the scanner on endpoints (`Foreign`) or
-- imported. Owning teams are worked out from the names when shown or notified.
CREATE TABLE external_certs (
    sha256     TEXT PRIMARY KEY,          -- of the DER, lowercase hex
    der        BLOB NOT NULL,
    subject    TEXT NOT NULL,
    issuer     TEXT NOT NULL,
    serial     TEXT NOT NULL,
    sans       TEXT NOT NULL,             -- JSON array
    not_before INTEGER NOT NULL,
    not_after  INTEGER NOT NULL,
    source     TEXT NOT NULL,             -- scan | import (the first one)
    muted      INTEGER NOT NULL DEFAULT 0,
    note       TEXT,
    added_by   TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL
);
CREATE INDEX external_certs_not_after ON external_certs(not_after);

-- Which endpoints served which external certificate, and when last.
CREATE TABLE external_cert_endpoints (
    sha256      TEXT NOT NULL REFERENCES external_certs(sha256) ON DELETE CASCADE,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (sha256, endpoint_id)
);
