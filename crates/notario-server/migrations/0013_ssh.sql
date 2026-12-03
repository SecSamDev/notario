-- SSH certificates issued by the user and host CAs (ssh.rs). The serial is random, non-zero
-- and below 2^63, so it fits SQLite's INTEGER; a KRL revokes it by (CA, serial).
CREATE TABLE ssh_certs (
    serial       INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL,          -- user | host
    ca_fp        TEXT NOT NULL,          -- SHA256:... of the signing CA
    key_id       TEXT NOT NULL,
    principals   TEXT NOT NULL,          -- JSON array: user names or host names
    pubkey_fp    TEXT NOT NULL,
    pubkey_type  TEXT NOT NULL,
    cert         TEXT NOT NULL,          -- the certificate line (type, base64, comment)
    valid_after  INTEGER NOT NULL,
    valid_before INTEGER NOT NULL,
    requested_by TEXT NOT NULL,          -- web:alice, cli:alice, token:ci
    user_id      INTEGER REFERENCES users(id) ON DELETE SET NULL,  -- owner of a user certificate
    created_at   INTEGER NOT NULL,
    revoked_at   INTEGER,
    revoked_by   TEXT
);
CREATE INDEX ssh_certs_kind ON ssh_certs(kind, revoked_at);
CREATE INDEX ssh_certs_user ON ssh_certs(user_id);

-- The current key revocation list, regenerated on every revocation and hourly.
CREATE TABLE krl_state (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    version      INTEGER NOT NULL,
    generated_at INTEGER NOT NULL,
    krl          BLOB NOT NULL
);

-- Principals (login names) the team's operators and admins get in SSH user certificates.
ALTER TABLE teams ADD COLUMN ssh_principals TEXT NOT NULL DEFAULT '[]';
