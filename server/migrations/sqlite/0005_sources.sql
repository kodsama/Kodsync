-- Which source (address or /64) opened each unauthenticated row, so one source
-- can be held to a share of the table. Rows from before this migration have no
-- source and count against no one.
ALTER TABLE challenges ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE offers ADD COLUMN source TEXT NOT NULL DEFAULT '';
CREATE INDEX challenges_source ON challenges (source, expires_at);
CREATE INDEX offers_source ON offers (source, expires_at);
