-- 0024: BGP sessions as the last poll read them (SPEC M4.9; the events of
-- M10): /routing/bgp/session is RouterOS's cache of sessions, established or
-- not; a session whose TCP connection never came up has no entry.
CREATE TABLE bgp_sessions (
  device_id      INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name           TEXT    NOT NULL,
  instance       TEXT,
  remote_address TEXT,
  remote_as      TEXT,
  local_as       TEXT,
  established    INTEGER NOT NULL,
  uptime         TEXT,
  last_started   TEXT,                 -- changes with every new establishment
  prefixes       INTEGER,
  PRIMARY KEY (device_id, name)
) WITHOUT ROWID;
