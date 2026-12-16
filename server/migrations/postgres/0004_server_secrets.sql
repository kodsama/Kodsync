-- Secrets the server keeps for itself, one row each, shared by every process on
-- the database. Rate-limit buckets are keyed by an HMAC under one of them, so a
-- stored row never holds a client address.
CREATE TABLE server_secrets (
    name TEXT PRIMARY KEY,
    value BYTEA NOT NULL
);
