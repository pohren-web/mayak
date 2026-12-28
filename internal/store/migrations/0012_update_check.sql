-- 0012: device actions (SPEC M4.12): the result of the last update check a
-- user started on the device page (the router asks MikroTik's server).
ALTER TABLE devices ADD COLUMN update_latest TEXT;
ALTER TABLE devices ADD COLUMN update_status TEXT;
ALTER TABLE devices ADD COLUMN update_checked_at TEXT;
