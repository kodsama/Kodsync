-- The kit's state the server keeps. A kit whose words recovered once, or whose
-- recovery a member cancelled, starts no other recovery until a kit entry
-- replaces it. Pools from before this migration start unspent: the server never
-- kept a record of their completed recoveries.
ALTER TABLE pools ADD COLUMN kit_spent BIGINT NOT NULL DEFAULT 0;
-- The store time, in milliseconds, the open recovery's start was filed at. The
-- wait runs from it. A row from before this migration gets the migration's own
-- time, which only makes its wait longer.
ALTER TABLE recovering ADD COLUMN started_ms BIGINT NOT NULL DEFAULT 0;
UPDATE recovering SET started_ms = (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT;
-- The device a file's bytes count against the per-device budget, or '' for a
-- file outside the budgeted paths. Files from before this migration count
-- against nobody.
ALTER TABLE pool_files ADD COLUMN charged_to TEXT NOT NULL DEFAULT '';
-- Bytes each device holds on the budgeted paths of a pool.
CREATE TABLE device_bytes (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    bytes BIGINT NOT NULL,
    PRIMARY KEY (pool_id, device_id)
);
-- Path ranges compare in byte order, so a listing's prefix range uses this
-- index whatever the database's locale. It is an index on an expression, so
-- the column keeps its collation and no table rewrite runs.
CREATE INDEX pool_files_path_c ON pool_files (pool_id, (path COLLATE "C"));
-- Every public key a device of the pool has held, sign or box, past keys
-- included. A new device may not take one of them. The backfill below holds
-- only the keys devices had at upgrade time: a key a device rekeyed away before
-- this migration is not recorded, so a new device could claim it. Rebuilding
-- that from chain history would mean replaying every feed at upgrade time.
CREATE TABLE pool_keys (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL,
    PRIMARY KEY (pool_id, public_key)
);
INSERT INTO pool_keys (pool_id, public_key) SELECT pool_id, sign_pub FROM devices
    ON CONFLICT DO NOTHING;
INSERT INTO pool_keys (pool_id, public_key) SELECT pool_id, box_pub FROM devices
    ON CONFLICT DO NOTHING;
-- Chain entries from feed segments the server could not apply yet, with the
-- segment's path and the entry's place in it. An owner entry names a device
-- the server has not seen; it applies when that device lands. Only entries
-- that verified are kept, and a segment's rows go when the segment does. A
-- pool holds at most 64 rows, see server/README.md.
CREATE TABLE pending_entries (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    entry_index BIGINT NOT NULL,
    entry BYTEA NOT NULL,
    PRIMARY KEY (pool_id, path, entry_index)
);
