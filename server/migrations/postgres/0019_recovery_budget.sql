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
-- Path ranges compare in byte order, so a listing's prefix range uses the
-- primary key whatever the database's locale.
ALTER TABLE pool_files ALTER COLUMN path TYPE TEXT COLLATE "C";
