-- Rendezvous presences: sealed bytes posted under an opaque topic. `source`
-- holds each address's share, `topic` the per-topic cap. Maintenance deletes
-- rows past `expires_at`.
CREATE TABLE presences (
    id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    presence BLOB NOT NULL,
    source TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX presences_topic ON presences (topic, expires_at);
CREATE INDEX presences_source ON presences (source, expires_at);
CREATE INDEX presences_expiry ON presences (expires_at);
