-- An offer's four sealed files: the new device's hello, a member's answer,
-- the device's reveal and the member's welcome. Each is written once and
-- sealed under the offer secret, which the server never sees. The hello
-- carries the owner hash: only the device that posted it removes the offer.
CREATE TABLE offer_files (
    offer_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK (name IN ('hello', 'answer', 'reveal', 'welcome')),
    data BLOB NOT NULL,
    owner_hash BLOB,
    source TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (offer_id, name)
) STRICT, WITHOUT ROWID;

CREATE INDEX offer_files_by_expiry ON offer_files (expires_at);
