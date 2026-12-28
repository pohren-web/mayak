-- 0059: Wi-Fi as last read (SPEC M4.5): JSON with the radios and virtual APs,
-- the configuration and security profiles (names and what they set, never a
-- key), the clients and the access points of a CAPsMAN; NULL = never read.
-- The number of clients goes to the sensor_* tiers as "wifi.clients".
ALTER TABLE devices ADD COLUMN wifi TEXT;
