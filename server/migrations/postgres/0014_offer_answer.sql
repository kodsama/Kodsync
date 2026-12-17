-- The member's answer to an offer: its nonce, sealed under the offer's K_psk.
-- The new device reveals only after it, and the welcome comes only after the
-- reveal, so the person compares the digits before any key leaves the member.
ALTER TABLE offers ADD COLUMN answer BYTEA;
