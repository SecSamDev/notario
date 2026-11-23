-- Scoped API tokens. Existing tokens keep full power ("*").
ALTER TABLE api_tokens ADD COLUMN expires_at INTEGER;                   -- NULL = never
ALTER TABLE api_tokens ADD COLUMN scopes TEXT NOT NULL DEFAULT '["*"]'; -- JSON array
ALTER TABLE api_tokens ADD COLUMN profiles TEXT;                        -- JSON array, NULL = any
ALTER TABLE api_tokens ADD COLUMN name_patterns TEXT;                   -- JSON array, NULL = any
ALTER TABLE api_tokens ADD COLUMN max_days INTEGER;                     -- NULL = profile maximum
