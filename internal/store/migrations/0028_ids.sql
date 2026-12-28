-- 0028: login attacks seen in the routers' syslog (SPEC M9.4). An offender:
-- a source address that failed to log in N times in the window, over the
-- whole fleet; listed until a set time (the block timeout, 72 h by default).
CREATE TABLE ids_offenders (
  ip          TEXT PRIMARY KEY,
  first_seen  INTEGER NOT NULL,   -- epoch ms of the burst that listed it
  last_seen   INTEGER NOT NULL,
  failures    INTEGER NOT NULL,   -- counted since it was listed
  devices     TEXT NOT NULL,      -- JSON: the device ids it hit
  users       TEXT NOT NULL,      -- JSON: the user names it tried (at most 20)
  vias        TEXT NOT NULL,      -- JSON: the services (ssh, rest-api, winbox, …)
  state       TEXT NOT NULL,      -- detected (audit mode)
  until       INTEGER NOT NULL    -- listed until (epoch ms)
);

-- Addresses and networks never counted, typed in by an admin.
CREATE TABLE ids_whitelist (
  id         INTEGER PRIMARY KEY,
  cidr       TEXT NOT NULL UNIQUE,  -- normalised: 203.0.113.0/24, 2001:db8::1/128
  note       TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
