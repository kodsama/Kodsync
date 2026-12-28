-- Registration put the creator's and the kit's keys on their device rows but not
-- in pool_keys, so a later add could take them. Every device's current keys are
-- recorded here with their owner; keys already recorded keep theirs.
INSERT INTO pool_keys (pool_id, public_key, device_id)
    SELECT pool_id, sign_pub, id FROM devices WHERE true
    ON CONFLICT DO NOTHING;
INSERT INTO pool_keys (pool_id, public_key, device_id)
    SELECT pool_id, box_pub, id FROM devices WHERE true
    ON CONFLICT DO NOTHING;
