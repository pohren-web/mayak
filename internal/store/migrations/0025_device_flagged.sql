-- 0025: device-mode "flagged" (SPEC M9.3). RouterOS 7.17+ flags a router
-- whose configuration it found suspicious and then limits some features; a
-- flagged router is the first thing to look at. NULL: not read (an older
-- RouterOS, or not read yet).
ALTER TABLE devices ADD COLUMN device_flagged INTEGER;
