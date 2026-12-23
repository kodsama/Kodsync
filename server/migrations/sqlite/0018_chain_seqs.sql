-- The chain seq of the last kit and owner entries the server applied. A
-- signed entry stays valid forever and snapshots carry old ones again, so an
-- older entry must not put back a kit or an owner a later one replaced.
ALTER TABLE pools ADD COLUMN kit_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pools ADD COLUMN owner_seq INTEGER NOT NULL DEFAULT 0;
