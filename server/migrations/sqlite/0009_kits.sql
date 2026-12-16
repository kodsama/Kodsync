-- Kit packages: one per pool, the sealed package of the kit its chain names.
-- The kit id is the key for a fetch. A kit change replaces the row, so the
-- old id is gone. Goes with the pool.
CREATE TABLE kit_packages (
    pool_id TEXT PRIMARY KEY REFERENCES pools (id) ON DELETE CASCADE,
    kit_id TEXT NOT NULL UNIQUE,
    package BLOB NOT NULL
) STRICT;
