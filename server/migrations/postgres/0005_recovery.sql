-- The entry kind and the server's receipt time sit beside each chain entry, so
-- a recovery's wait and its veto are read from the chain without parsing it.
-- Rows written before this migration have no kind; no recovery entry existed
-- before it, so none is lost.
ALTER TABLE chain_entries ADD COLUMN kind BIGINT;
ALTER TABLE chain_entries ADD COLUMN received_at BIGINT;
CREATE INDEX chain_entries_kind ON chain_entries (pool_id, kind, seq);

-- The one open recovery of a pool. The device has no devices row and gets no
-- wraps until it completes; a veto or the completion removes this row.
CREATE TABLE recoveries (
    pool_id TEXT NOT NULL PRIMARY KEY REFERENCES pools (id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    sign_pub BYTEA NOT NULL,
    box_pub BYTEA NOT NULL,
    platform TEXT NOT NULL,
    client TEXT NOT NULL,
    library TEXT NOT NULL,
    protocol_min BIGINT NOT NULL,
    protocol_max BIGINT NOT NULL,
    started_at BIGINT NOT NULL
);
