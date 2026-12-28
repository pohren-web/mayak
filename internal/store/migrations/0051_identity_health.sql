-- 0051: SPEC M3.4, the router's /system identity name and its /system health
-- sensors as last read (JSON [{name,value,type}]); NULL = not read yet.
ALTER TABLE devices ADD COLUMN identity TEXT;
ALTER TABLE devices ADD COLUMN health TEXT;
