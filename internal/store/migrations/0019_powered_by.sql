-- 0019: PoE-aware upgrade order (SPEC M6.8): the device that powers this one
-- over PoE (its PSE), set by hand. An upgrade run takes a powered device
-- before its PSE: the PSE's reboot cuts the power of everything behind it.
ALTER TABLE devices ADD COLUMN powered_by INTEGER REFERENCES devices(id) ON DELETE SET NULL;
