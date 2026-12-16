-- Blob chunks: sealed bytes under the pool and a random blob id. Like records,
-- they count toward the pool's bytes and go with the pool.
CREATE TABLE blob_chunks (
    pool_id TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    blob_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (pool_id, blob_id, idx)
) STRICT, WITHOUT ROWID;
