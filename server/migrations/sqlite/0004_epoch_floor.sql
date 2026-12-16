-- Forward secrecy. Once every active device has acknowledged the current epoch,
-- the pool raises its record floor: writes sealed under an older epoch are
-- refused from `record_floor_at` (unix seconds) on, so a grace period lets
-- slow devices re-seal first. `acked_epoch` is the newest epoch a device has
-- acknowledged after re-sealing and dropping its older keys.
ALTER TABLE pools ADD COLUMN record_floor INTEGER NOT NULL DEFAULT 1;
ALTER TABLE pools ADD COLUMN record_floor_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN acked_epoch INTEGER NOT NULL DEFAULT 0;
