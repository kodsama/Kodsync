-- A delete entry ends the pool: the server refuses its writes from this day on,
-- and the sweep purges the pool once the devices have had the keep window to
-- read the tombstone. Null while the pool lives.
ALTER TABLE pools ADD COLUMN deleted_on TEXT;
CREATE INDEX pools_deleted_on ON pools (deleted_on) WHERE deleted_on IS NOT NULL;
