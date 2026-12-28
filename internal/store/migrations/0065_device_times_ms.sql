-- The time columns of devices in epoch milliseconds, like sessions and the
-- metric tiers (REVIEW BUG-9, queue 26). They were datetime('now') strings
-- without a zone. The API gives the same UTC strings as before
-- (fleet.utcText). A column cannot change its type in SQLite: each is added
-- anew as INTEGER, filled from the old one, the old one dropped and the new
-- one renamed. created_at/updated_at lose their DEFAULT that way; the
-- trigger below sets them on an insert that leaves them out.
ALTER TABLE devices ADD COLUMN last_check_ms INTEGER;
ALTER TABLE devices ADD COLUMN last_seen_ms INTEGER;
ALTER TABLE devices ADD COLUMN created_at_ms INTEGER;
ALTER TABLE devices ADD COLUMN updated_at_ms INTEGER;
ALTER TABLE devices ADD COLUMN update_checked_at_ms INTEGER;
ALTER TABLE devices ADD COLUMN host2_since_ms INTEGER;
ALTER TABLE devices ADD COLUMN host2_checked_at_ms INTEGER;

UPDATE devices SET
  last_check_ms        = CAST(strftime('%s', last_check) AS INTEGER) * 1000,
  last_seen_ms         = CAST(strftime('%s', last_seen) AS INTEGER) * 1000,
  created_at_ms        = COALESCE(CAST(strftime('%s', created_at) AS INTEGER) * 1000, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  updated_at_ms        = COALESCE(CAST(strftime('%s', updated_at) AS INTEGER) * 1000, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  update_checked_at_ms = CAST(strftime('%s', update_checked_at) AS INTEGER) * 1000,
  host2_since_ms       = CAST(strftime('%s', host2_since) AS INTEGER) * 1000,
  host2_checked_at_ms  = CAST(strftime('%s', host2_checked_at) AS INTEGER) * 1000;

ALTER TABLE devices DROP COLUMN last_check;
ALTER TABLE devices DROP COLUMN last_seen;
ALTER TABLE devices DROP COLUMN created_at;
ALTER TABLE devices DROP COLUMN updated_at;
ALTER TABLE devices DROP COLUMN update_checked_at;
ALTER TABLE devices DROP COLUMN host2_since;
ALTER TABLE devices DROP COLUMN host2_checked_at;

ALTER TABLE devices RENAME COLUMN last_check_ms TO last_check;
ALTER TABLE devices RENAME COLUMN last_seen_ms TO last_seen;
ALTER TABLE devices RENAME COLUMN created_at_ms TO created_at;
ALTER TABLE devices RENAME COLUMN updated_at_ms TO updated_at;
ALTER TABLE devices RENAME COLUMN update_checked_at_ms TO update_checked_at;
ALTER TABLE devices RENAME COLUMN host2_since_ms TO host2_since;
ALTER TABLE devices RENAME COLUMN host2_checked_at_ms TO host2_checked_at;

CREATE TRIGGER devices_created_ms AFTER INSERT ON devices
WHEN NEW.created_at IS NULL OR NEW.updated_at IS NULL
BEGIN
  UPDATE devices SET
    created_at = COALESCE(NEW.created_at, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    updated_at = COALESCE(NEW.updated_at, CAST(unixepoch('subsec') * 1000 AS INTEGER))
  WHERE id = NEW.id;
END;
