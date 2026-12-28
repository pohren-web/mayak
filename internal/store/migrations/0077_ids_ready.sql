-- 0077: the measurement before auto mode, checked against the routers' own
-- logs, and what each router still lacks for it (queue 81, 82).

-- the routers' own logs were found to hold the failures of this offender
ALTER TABLE ids_offenders ADD COLUMN in_logs INTEGER NOT NULL DEFAULT 0;

-- new offenders of the hour found in the routers' own logs. NULL: an hour
-- counted before, when nobody asked the routers.
ALTER TABLE ids_hourly ADD COLUMN in_logs INTEGER;

-- how a router's syslog last came, and whether its log could be read
CREATE TABLE ids_heard (
  device_id  INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  trusted_at INTEGER, -- epoch ms: over TCP from its management address, CEF
  other_at   INTEGER, -- any other way, from an address of its own
  login_at   INTEGER, -- a login message that proves itself (ADR-0011)
  log_at     INTEGER, -- its own log was asked last
  log_error  TEXT NOT NULL DEFAULT ''
);
