-- Each offer write counts the files and bytes its source holds. Without this
-- index that count reads every live offer.
CREATE INDEX offer_files_by_source ON offer_files (source, expires_at);
