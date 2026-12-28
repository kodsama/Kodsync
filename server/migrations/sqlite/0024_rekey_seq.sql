-- The chain seq of the last rekey the server applied for each device. A rekey
-- at or below it is an older one relayed again and changes nothing, so a device's
-- keys cannot be rolled back. Rows from before this migration start at 0.
ALTER TABLE devices ADD COLUMN rekey_seq INTEGER NOT NULL DEFAULT 0;
