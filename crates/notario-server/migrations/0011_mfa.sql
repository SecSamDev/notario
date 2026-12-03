-- Two-factor login (TOTP, RFC 6238) for local accounts (totp.rs, web/mfa.rs).
-- secret_enc is sealed with the master key, bound to the user id. enabled_at is NULL while
-- enrolment waits for the first code. last_step is the last accepted 30-second step: a code
-- is never accepted twice.
CREATE TABLE user_totp (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    enabled_at INTEGER,
    last_step INTEGER NOT NULL DEFAULT 0
);

-- One-time recovery codes: SHA-256 of the normalized code (50 random bits each).
CREATE TABLE user_recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

-- How a session was opened: password, totp (password + second factor) or oidc.
ALTER TABLE sessions ADD COLUMN auth TEXT NOT NULL DEFAULT 'password';
