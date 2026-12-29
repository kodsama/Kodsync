-- The hash of each open recovery's start, which a member's countersign signs.
-- A recovery opened before this migration has none, so only an uncontested
-- wait completes it.
ALTER TABLE recovering ADD COLUMN start_hash BLOB NOT NULL DEFAULT x'';
