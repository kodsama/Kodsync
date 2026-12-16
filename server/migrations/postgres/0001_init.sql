-- Activity is kept as days (YYYY-MM-DD, UTC). Only expiries are timestamps (unix seconds).
-- Everything binary is opaque to the server: keys, wraps and record data are stored as sent.
-- Integers are BIGINT so every counter and seq decodes as i64 on both backends.

CREATE TABLE pools (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    -- The device that holds the owner role; set by the genesis entry.
    owner_id TEXT NOT NULL,
    protocol BIGINT NOT NULL,
    current_epoch BIGINT NOT NULL DEFAULT 1,
    rotation_due BIGINT NOT NULL DEFAULT 0,
    recovery_sign_pub BYTEA NOT NULL,
    recovery_box_pub BYTEA NOT NULL,
    recovery_kdf BIGINT NOT NULL,
    created_on TEXT NOT NULL,
    last_write_on TEXT NOT NULL,
    last_session_on TEXT NOT NULL,
    record_count BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0,
    -- One counter per pool; every accepted write takes the next value.
    next_seq BIGINT NOT NULL DEFAULT 1
);

-- The membership chain, one row per entry in order. `raw` is the entry as
-- received, so hashes and signatures never depend on a re-encoding. The
-- pool's head is its highest seq.
CREATE TABLE chain_entries (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    seq BIGINT NOT NULL,
    hash BYTEA NOT NULL,
    raw BYTEA NOT NULL,
    PRIMARY KEY (pool_id, seq)
);

-- A removed device keeps its row for 90 days so it can learn it was removed.
CREATE TABLE devices (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'invited', 'removed')),
    sign_pub BYTEA NOT NULL,
    box_pub BYTEA NOT NULL,
    platform TEXT NOT NULL,
    client TEXT NOT NULL,
    library TEXT NOT NULL,
    protocol_min BIGINT NOT NULL,
    protocol_max BIGINT NOT NULL,
    joined_on TEXT NOT NULL,
    joined_protocol BIGINT NOT NULL,
    joined_library TEXT NOT NULL,
    last_seen_on TEXT NOT NULL,
    read_seq BIGINT NOT NULL DEFAULT 0,
    invite_expires_at BIGINT,
    removed_on TEXT,
    PRIMARY KEY (pool_id, id)
);

-- recipient is a device id or the literal 'recovery', so it is not a foreign key.
CREATE TABLE wraps (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    blob BYTEA NOT NULL,
    PRIMARY KEY (pool_id, recipient, epoch)
);

CREATE TABLE records (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    rev BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    deleted BIGINT NOT NULL,
    data BYTEA NOT NULL,
    PRIMARY KEY (pool_id, id)
);

CREATE INDEX records_by_seq ON records (pool_id, seq);

CREATE TABLE sessions (
    token_hash BYTEA PRIMARY KEY,
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX sessions_by_device ON sessions (pool_id, device_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

CREATE TABLE challenges (
    challenge TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL
);

CREATE INDEX challenges_by_expiry ON challenges (expires_at);

CREATE TABLE offers (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    hello BYTEA NOT NULL,
    -- SHA-512 of the new device's owner token; only it cancels, collects or reveals.
    owner_hash BYTEA NOT NULL,
    expires_at BIGINT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('waiting', 'welcomed', 'collected')),
    pool_id TEXT,
    welcome BYTEA,
    invite_expires_at BIGINT,
    -- The new device's nonce, sealed under the offer's K_psk, posted after it
    -- has opened the welcome. Kept until the offer expires.
    reveal BYTEA
);

CREATE INDEX offers_by_expiry ON offers (expires_at);

-- Ids of deleted pools, never reused: a device still holding a deleted pool's
-- cursor or keys must not land in a new pool under the same id, and an
-- entitlement token bound to the id stays single use. No other data is kept.
CREATE TABLE retired_pool_ids (
    id TEXT PRIMARY KEY
);

CREATE FUNCTION pools_retire_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO retired_pool_ids (id) VALUES (OLD.id) ON CONFLICT DO NOTHING;
    RETURN OLD;
END;
$$;

CREATE TRIGGER pools_retire_id AFTER DELETE ON pools
FOR EACH ROW EXECUTE FUNCTION pools_retire_id();
