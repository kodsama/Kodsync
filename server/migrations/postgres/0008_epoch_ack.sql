-- The signature a device put on its epoch acknowledgement. Clients check it
-- against the device's chain key before they trust a raised record floor.
ALTER TABLE devices ADD COLUMN ack_sig BYTEA;
