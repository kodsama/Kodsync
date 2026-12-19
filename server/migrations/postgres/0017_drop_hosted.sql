-- Feed pools only: the hosted tables go. No data carries over; a hosted pool
-- is not migrated. Their indexes go with them.
DROP TABLE IF EXISTS records;
DROP TABLE IF EXISTS blob_chunks;
DROP TABLE IF EXISTS wraps;
DROP TABLE IF EXISTS chain_entries;
DROP TABLE IF EXISTS recoveries;
DROP TABLE IF EXISTS offers;
