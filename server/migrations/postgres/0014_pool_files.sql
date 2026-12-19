-- A feed pool's files: signed segments, epoch wraps, recovery files, offers,
-- clock probes and blob chunks, by path. The server stores the bytes as the
-- device sent them; written_ms is the store's clock, which a recovery wait
-- reads instead of any device's.
CREATE TABLE pool_files (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    data BYTEA NOT NULL,
    written_ms BIGINT NOT NULL,
    PRIMARY KEY (pool_id, path)
);
