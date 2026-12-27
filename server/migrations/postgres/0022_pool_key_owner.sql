-- The device each recorded key belongs to, so a rekey may take only a key its
-- own device has held. A key with no owner came from before owners were kept:
-- it is taken by every rekey, since its device is unknown. Current keys get
-- their owner here; past keys of the migration's time stay unowned, as 0019 left them.
ALTER TABLE pool_keys ADD COLUMN device_id TEXT;
UPDATE pool_keys SET device_id = (
    SELECT d.id FROM devices d
    WHERE d.pool_id = pool_keys.pool_id AND pool_keys.public_key IN (d.sign_pub, d.box_pub)
    LIMIT 1
);
