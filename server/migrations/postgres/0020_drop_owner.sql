-- A pool has no owner. An owner entry changes nothing, so the server keeps no
-- owner, no owner seq and no waiting entries. Every active member holds the
-- same authority, so no row needs the column that named one.
DROP TABLE pending_entries;
ALTER TABLE pools DROP COLUMN owner_seq;
ALTER TABLE pools DROP COLUMN owner_id;
