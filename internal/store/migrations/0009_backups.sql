-- 0009: configuration backups (SPEC M7). Text exports (/export) kept gzip-
-- compressed; an export identical to the latest one only refreshes
-- checked_at (M7.1). Times are epoch milliseconds.
CREATE TABLE backups (
  id         INTEGER PRIMARY KEY,
  device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,        -- first taken
  checked_at INTEGER NOT NULL,        -- last time the router still had exactly this configuration
  routeros   TEXT,                    -- version from the export header
  sha256     TEXT    NOT NULL,        -- of the export without its time line
  size       INTEGER NOT NULL,        -- bytes, uncompressed
  complete   INTEGER NOT NULL,        -- 0: a truncated export is never a restore point (M7.2)
  problem    TEXT,                    -- why it is not complete
  trigger    TEXT    NOT NULL,        -- schedule | manual
  content    BLOB    NOT NULL         -- gzip
);
CREATE INDEX backups_device ON backups(device_id, id);

-- Schedules (M7.3): the device's own, else its site's, else the global one.
-- interval_hours 0 = explicitly none. start_minute: minutes after 00:00 UTC.
CREATE TABLE backup_schedules (
  scope          TEXT    NOT NULL CHECK (scope IN ('global', 'site', 'device')),
  ref_id         INTEGER NOT NULL DEFAULT 0,  -- site or device id; 0 for global
  interval_hours INTEGER NOT NULL,
  start_minute   INTEGER NOT NULL DEFAULT 0,
  keep_count     INTEGER,                     -- NULL: no limit (M7.4)
  keep_days      INTEGER,                     -- NULL: no limit
  PRIMARY KEY (scope, ref_id)
);

-- The last attempt per device (health, M7.5).
CREATE TABLE backup_state (
  device_id    INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  last_attempt INTEGER NOT NULL,
  last_error   TEXT
);
