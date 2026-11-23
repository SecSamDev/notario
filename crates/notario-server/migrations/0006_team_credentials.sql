-- Team-owned API tokens and EAB keys. NULL team = global (admins only). CASCADE, never
-- SET NULL: deleting a team must never turn its credentials into global ones.
ALTER TABLE api_tokens ADD COLUMN team_id INTEGER REFERENCES teams(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN created_by TEXT;
CREATE UNIQUE INDEX api_tokens_team_name ON api_tokens(team_id, name) WHERE team_id IS NOT NULL;

ALTER TABLE acme_eab_keys ADD COLUMN team_id INTEGER REFERENCES teams(id) ON DELETE CASCADE;

-- Copied from the EAB key at registration. No foreign key: a missing team fails closed, and
-- deleting a team deactivates its accounts.
ALTER TABLE acme_accounts ADD COLUMN team_id INTEGER;
