-- 0075: when a router was first seen with another RouterOS version (queue 76,
-- the report of a month), by whoever it was upgraded. Kept as long as the
-- availability of the days.
CREATE TABLE routeros_changes (
  id           INTEGER PRIMARY KEY,
  device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  at           INTEGER NOT NULL,        -- epoch ms: the first poll that saw it
  from_version TEXT    NOT NULL,
  to_version   TEXT    NOT NULL
);
CREATE INDEX routeros_changes_at ON routeros_changes (at);
