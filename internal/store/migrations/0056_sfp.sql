-- 0056: SFP optics as last read (SPEC M3.5): JSON, one entry per port with a
-- module (its default-name, name, module and readings); NULL = never read.
-- The history goes to the sensor_* tiers under "sfp.<default-name>.<reading>".
ALTER TABLE devices ADD COLUMN sfp TEXT;
