CREATE TABLE audit_events (
    id        INTEGER PRIMARY KEY,
    ts        INTEGER NOT NULL,
    actor     TEXT NOT NULL,              -- web:<user> | token:<name> | acme-account-<id> | system | cli
    client_ip TEXT,
    action    TEXT NOT NULL,              -- dotted, e.g. cert.issue
    target    TEXT,                       -- serial, token name, EAB kid, endpoint …
    outcome   TEXT NOT NULL,              -- ok | denied | failed
    detail    TEXT                        -- JSON object
);
CREATE INDEX audit_ts ON audit_events(ts);
CREATE INDEX audit_target ON audit_events(target);
CREATE INDEX audit_action ON audit_events(action);
