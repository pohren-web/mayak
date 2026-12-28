-- 0071: availability (queue 55), counted poll by poll from now on: per day
-- (the server's local date) the time a router - iface '' - or one of its
-- uplinks was up and down. Time Mayak was not polling is in neither. An
-- outage is a run of polls that found it down; to_ts is the last of them, or
-- when it was found up again (ended = 1).
CREATE TABLE availability (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  day       TEXT NOT NULL,              -- YYYY-MM-DD
  up_ms     INTEGER NOT NULL DEFAULT 0,
  down_ms   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (device_id, iface, day)
) WITHOUT ROWID;

CREATE TABLE outages (
  id        INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  kind      TEXT NOT NULL,              -- offline (a router) | down (the link) | silent (the provider)
  from_ts   INTEGER NOT NULL,           -- epoch ms
  to_ts     INTEGER NOT NULL,
  down_ms   INTEGER NOT NULL DEFAULT 0, -- of it, while Mayak was polling
  ended     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX outages_device ON outages (device_id, iface, ended);
CREATE INDEX outages_to ON outages (to_ts);
