-- The signing keys a device used before a rekey, each with the seqs it signs:
-- from the seq its era started at up to the rekey's fromSeq. A segment below
-- the current era is checked under the key of its own era, so a route that
-- lacks an old segment can still take it after the device rekeyed. Devices
-- rekeyed before this migration have no rows and keep their current key alone.
CREATE TABLE device_key_eras (
    pool_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    sign_pub BLOB NOT NULL,
    from_seq INTEGER NOT NULL,
    until_seq INTEGER NOT NULL,
    PRIMARY KEY (pool_id, device_id, sign_pub),
    FOREIGN KEY (pool_id, device_id) REFERENCES devices (pool_id, id) ON DELETE CASCADE
) STRICT;
-- The first seq the device's current key signs. Rows from before this
-- migration start at 0.
ALTER TABLE devices ADD COLUMN sign_from_seq INTEGER NOT NULL DEFAULT 0;
