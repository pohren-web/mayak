-- 0030: pausing a device or a site (SPEC M16.2). A paused device is a disabled
-- one that remembers it was paused: NULL = not paused, 0 = until resumed by
-- hand, else the time (epoch ms) it is switched on again by itself.
ALTER TABLE devices ADD COLUMN paused_until INTEGER;
