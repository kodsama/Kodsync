-- The maintenance sweep finds lapsed invites, removed devices and pools with
-- tombstones. Without these it scans whole tables every round.
CREATE INDEX devices_invite_lapse ON devices (status, invite_expires_at);
CREATE INDEX devices_removed_on ON devices (status, removed_on);
CREATE INDEX records_tombstones ON records (pool_id, seq) WHERE deleted = 1;
