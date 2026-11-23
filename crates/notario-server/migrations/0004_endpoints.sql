-- TLS endpoints checked by the scanner (scanner.rs).
CREATE TABLE endpoints (
    id                 INTEGER PRIMARY KEY,
    host               TEXT NOT NULL,
    port               INTEGER NOT NULL,
    sni                TEXT NOT NULL DEFAULT '',   -- '' = use host (no SNI for IPs)
    source             TEXT NOT NULL,              -- auto | manual
    muted              INTEGER NOT NULL DEFAULT 0,
    status             TEXT,                       -- NULL until the first scan
    detail             TEXT,
    observed_sha256    TEXT,
    observed_serial    TEXT,
    observed_subject   TEXT,
    observed_issuer    TEXT,
    observed_not_after INTEGER,
    chain_complete     INTEGER,
    last_scan_at       INTEGER,
    last_change_at     INTEGER,
    created_at         INTEGER NOT NULL,
    UNIQUE (host, port, sni)
);
CREATE INDEX endpoints_sha256 ON endpoints(observed_sha256);
