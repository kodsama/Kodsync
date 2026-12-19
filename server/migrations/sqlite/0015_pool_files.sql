-- A feed pool's files: signed segments, epoch wraps, recovery files, offers,
-- clock probes and blob chunks, by path. The server stores the bytes as the
-- device sent them; written_ms is the store's clock, which a recovery wait
-- reads instead of any device's.
CREATE TABLE pool_files (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    data BLOB NOT NULL,
    written_ms INTEGER NOT NULL,
    PRIMARY KEY (pool_id, path)
) STRICT, WITHOUT ROWID;

-- The signed entry that removed each device, as the feeds carried it. A
-- removed device that signs in gets it back, so it can prove the removal to
-- itself before it drops the pool's keys.
CREATE TABLE removals (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    entry BLOB NOT NULL,
    PRIMARY KEY (pool_id, device_id)
) STRICT, WITHOUT ROWID;

-- A device whose recovery a kit started. It signs in only once the kit's
-- complete lets it in: it then moves to devices, invited.
CREATE TABLE recovering (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    sign_pub BLOB NOT NULL,
    box_pub BLOB NOT NULL,
    PRIMARY KEY (pool_id, device_id)
) STRICT, WITHOUT ROWID;
