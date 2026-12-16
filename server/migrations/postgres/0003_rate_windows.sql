-- Fixed-window request counters shared by every process on this database.
-- SQLite keeps its counters in memory because one process owns the file.
CREATE TABLE rate_windows (
    limiter TEXT NOT NULL,
    bucket TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    hits BIGINT NOT NULL,
    PRIMARY KEY (limiter, bucket)
);
CREATE INDEX rate_windows_by_start ON rate_windows (started_at);
