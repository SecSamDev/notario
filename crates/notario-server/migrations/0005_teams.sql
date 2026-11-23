-- Users, teams and roles. Existing users keep full power (admin), as 0003 did for tokens.
ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
UPDATE users SET is_admin = 1;

-- A team owns the certificates whose names all match its patterns (same rule as tokens).
CREATE TABLE teams (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    description   TEXT NOT NULL DEFAULT '',
    profiles      TEXT,                   -- JSON array, NULL = any
    name_patterns TEXT NOT NULL,          -- JSON array, never empty
    max_days      INTEGER,                -- NULL = profile maximum
    created_at    INTEGER NOT NULL
);

CREATE TABLE team_members (
    team_id  INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role     TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    added_at INTEGER NOT NULL,
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user ON team_members(user_id);
