CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE certificates (
    id                INTEGER PRIMARY KEY,
    serial            TEXT NOT NULL UNIQUE,
    profile           TEXT NOT NULL,
    common_name       TEXT NOT NULL,
    sans              TEXT NOT NULL,      -- JSON array
    subject           TEXT NOT NULL,
    not_before        INTEGER NOT NULL,
    not_after         INTEGER NOT NULL,
    sha256            TEXT NOT NULL,
    key_type          TEXT NOT NULL,
    pem               TEXT NOT NULL,
    key_enc           BLOB,               -- AES-GCM(master key) of PKCS#8 DER, when stored
    source            TEXT NOT NULL,      -- web | api | acme | self
    requested_by      TEXT NOT NULL,
    acme_account_id   INTEGER,
    renewed_from      TEXT,
    revoked_at        INTEGER,
    revocation_reason TEXT,
    created_at        INTEGER NOT NULL
);
CREATE INDEX certificates_not_after ON certificates(not_after);
CREATE INDEX certificates_cn ON certificates(common_name);

CREATE TABLE crl_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    crl_number  INTEGER NOT NULL,
    der         BLOB NOT NULL,
    this_update INTEGER NOT NULL,
    next_update INTEGER NOT NULL
);

CREATE TABLE acme_eab_keys (
    kid        TEXT PRIMARY KEY,
    hmac_key   TEXT NOT NULL,             -- base64url
    label      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE acme_accounts (
    id         INTEGER PRIMARY KEY,
    thumbprint TEXT NOT NULL UNIQUE,
    jwk        TEXT NOT NULL,
    contact    TEXT NOT NULL,             -- JSON array
    status     TEXT NOT NULL,
    eab_kid    TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE acme_orders (
    id          TEXT PRIMARY KEY,
    account_id  INTEGER NOT NULL REFERENCES acme_accounts(id),
    status      TEXT NOT NULL,
    identifiers TEXT NOT NULL,            -- JSON array of {type,value}
    expires     INTEGER NOT NULL,
    error       TEXT,
    cert_serial TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX acme_orders_account ON acme_orders(account_id);

CREATE TABLE acme_authzs (
    id         TEXT PRIMARY KEY,
    order_id   TEXT NOT NULL REFERENCES acme_orders(id),
    id_type    TEXT NOT NULL,
    id_value   TEXT NOT NULL,
    wildcard   INTEGER NOT NULL,
    status     TEXT NOT NULL,
    expires    INTEGER NOT NULL
);
CREATE INDEX acme_authzs_order ON acme_authzs(order_id);

CREATE TABLE acme_challenges (
    id           TEXT PRIMARY KEY,
    authz_id     TEXT NOT NULL REFERENCES acme_authzs(id),
    type         TEXT NOT NULL,
    token        TEXT NOT NULL,
    status       TEXT NOT NULL,
    validated_at INTEGER,
    error        TEXT
);
CREATE INDEX acme_challenges_authz ON acme_challenges(authz_id);
