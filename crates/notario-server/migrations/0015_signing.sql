-- Managed code-signing keys (codesign.rs): the key never leaves the server. A file key is
-- PKCS#8 sealed with master.key and bound to the key's name; a token key is the token's
-- settings as JSON (module, token_label, key_label, pin_file; never the PIN).
CREATE TABLE signing_keys (
    id               INTEGER PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    team_id          INTEGER REFERENCES teams(id) ON DELETE SET NULL,  -- NULL: administrators only
    cert_serial      TEXT NOT NULL,          -- the current code-signing certificate
    backend          TEXT NOT NULL,          -- file | pkcs11
    key_ref          BLOB NOT NULL,
    key_type         TEXT NOT NULL,          -- rsa3072, ecdsa-p256, ...
    require_approval INTEGER NOT NULL DEFAULT 0,
    created_by       TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    retired_at       INTEGER
);
CREATE INDEX signing_keys_team ON signing_keys(team_id);

-- 0 for certificates of managed signing keys: key.pem, PFX and the key in the ZIP refuse.
ALTER TABLE certificates ADD COLUMN exportable INTEGER NOT NULL DEFAULT 1;
