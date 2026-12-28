-- 0072: when each device first and last sent a syslog line from an address
-- of its own (queue 61). Kept apart from the lines: they are removed after
-- the retention, and a router silent for longer than that would look like
-- one that has never sent any.
CREATE TABLE log_seen (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  first_at  INTEGER NOT NULL, -- epoch ms
  last_at   INTEGER NOT NULL
);
INSERT INTO log_seen (device_id, first_at, last_at)
  SELECT device_id, MIN(ts), MAX(ts) FROM logs
  WHERE device_id IS NOT NULL AND COALESCE(by_name, 0) = 0 GROUP BY device_id;
