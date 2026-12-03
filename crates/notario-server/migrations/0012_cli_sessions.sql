-- Command-line sessions (`notario login --web`, approved on /device) live next to the web
-- sessions, so everything that ends a user's web sessions (disabling, password reset, log out
-- everywhere, turning 2FA off) ends them too. kind = 'web' (a browser cookie) or 'cli' (a
-- bearer token for the REST API); neither is accepted in place of the other.
ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'web';
ALTER TABLE sessions ADD COLUMN created_at INTEGER;
ALTER TABLE sessions ADD COLUMN last_used_at INTEGER;
-- CLI sessions: the host name the client reported (not verified) and the address that asked.
ALTER TABLE sessions ADD COLUMN client TEXT;
ALTER TABLE sessions ADD COLUMN ip TEXT;
CREATE INDEX sessions_user ON sessions(user_id);
