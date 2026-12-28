-- 0100: who dials in to a router over PPP, and when last (queue 183): to know
-- whom an old VPN is still used by before it is switched off. Names and times
-- only; a password is never asked for.
CREATE TABLE vpn_users (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name      TEXT    NOT NULL,
  service   TEXT    NOT NULL,           -- what the entry allows: any, pptp, l2tp, ...
  disabled  INTEGER NOT NULL,
  last_out  INTEGER,                    -- epoch ms, by the clock of the router: the last time it hung up; NULL: never, or not said
  seen_at   INTEGER,                    -- epoch ms: when a poll last found it connected
  seen_via  TEXT    NOT NULL DEFAULT '', -- over what then: pptp, l2tp, ...
  read_at   INTEGER NOT NULL,           -- epoch ms: the last reading of the list
  PRIMARY KEY (device_id, name)
) WITHOUT ROWID;
