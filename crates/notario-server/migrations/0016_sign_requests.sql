-- 0.7.0: the signing API. A request against a key that needs approval waits here for a
-- second person; requests against other keys are signed at once and only audited.
CREATE TABLE sign_requests (
    -- Random 128-bit id in hex: the requester polls it, so it must not be guessable.
    id TEXT PRIMARY KEY,
    key_id INTEGER NOT NULL REFERENCES signing_keys(id) ON DELETE CASCADE,
    digest_alg TEXT NOT NULL,
    digest BLOB NOT NULL,
    file_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    -- Audit actor of the request (`token:<name>`, `cli:<user>`, `user:<user>`).
    requested_by TEXT NOT NULL,
    -- The person behind it: the user, or the user who made the token. Can't approve it.
    requester TEXT,
    -- pending, signed, denied, expired, failed
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_by TEXT,
    decided_at INTEGER,
    note TEXT,
    -- The raw signature, once signed (not secret).
    signature BLOB
);
CREATE INDEX sign_requests_key_status ON sign_requests(key_id, status);

-- Signing keys an API token with the `sign` scope may use (JSON list; NULL = its team's keys).
ALTER TABLE api_tokens ADD COLUMN signing_keys TEXT;
