-- Expiry and endpoint notifications (notify.rs).
ALTER TABLE teams ADD COLUMN notify_emails TEXT;                          -- JSON array, NULL = none
ALTER TABLE teams ADD COLUMN webhook_url TEXT;                            -- NULL = none
ALTER TABLE teams ADD COLUMN webhook_kind TEXT NOT NULL DEFAULT 'json';   -- json | slack | teams
ALTER TABLE teams ADD COLUMN notify_endpoints INTEGER NOT NULL DEFAULT 1;

-- What was already sent, so each threshold is announced once per recipient and channel.
CREATE TABLE notifications_sent (
    kind      TEXT NOT NULL,      -- expiry | endpoint
    subject   TEXT NOT NULL,      -- certificate serial | endpoint id:status:sha256
    threshold INTEGER NOT NULL,   -- days (expiry) or 0
    team_id   INTEGER NOT NULL,   -- 0 = administrators
    channel   TEXT NOT NULL,      -- email | webhook
    sent_at   INTEGER NOT NULL,
    PRIMARY KEY (kind, subject, threshold, team_id, channel)
);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
