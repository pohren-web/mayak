-- 0090: how far the measurement before auto mode has come (queue 87, SPEC
-- M9.4). Seven days of watching are asked for, and an hour in which Mayak was
-- stopped or no router sent its log is no hour of watching.
CREATE TABLE ids_watched (
  hour     INTEGER PRIMARY KEY, -- epoch hours (ms / 3600000)
  minutes  INTEGER NOT NULL,    -- of it, while the watch ran
  messages INTEGER NOT NULL     -- syslog lines of the routers in it
);
-- the hours before this version: watched when a router's line is stored
INSERT INTO ids_watched (hour, minutes, messages)
  SELECT ts / 3600000, 60, COUNT(*) FROM logs
  WHERE device_id IS NOT NULL AND COALESCE(by_name, 0) = 0 GROUP BY ts / 3600000;

-- since when it is measured by the same rules (one row)
CREATE TABLE ids_measure (
  id    INTEGER PRIMARY KEY CHECK (id = 1),
  since INTEGER NOT NULL, -- epoch ms
  rules TEXT NOT NULL     -- what a count depends on: the settings and the version of the counting
);
