-- 0031: the role of a device (SPEC M16.9): router, switch or access point. NULL =
-- told from the model (CRS/CSS: a switch; cAP/wAP: an access point); a value
-- set by hand wins.
ALTER TABLE devices ADD COLUMN role TEXT;
