-- 0057: LTE radio as last read (SPEC M4.8): JSON, one entry per LTE interface
-- (its default-name, name, operator, cell and signal; never IMSI, ICCID or
-- IMEI); NULL = never read. The signal history goes to the sensor_* tiers
-- under "lte.<default-name>.<reading>".
ALTER TABLE devices ADD COLUMN lte TEXT;
