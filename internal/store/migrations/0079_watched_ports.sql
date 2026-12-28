-- 0079: the interfaces watched on a device, chosen by hand (queue 90, SPEC
-- M4.1): JSON list of their names; the webhooks are told when one stops
-- running and runs again
ALTER TABLE devices ADD COLUMN watched_ports TEXT;
