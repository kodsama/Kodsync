-- The recovery kit has one key stretching scheme now, so no column names it.
ALTER TABLE pools DROP COLUMN recovery_kdf;
