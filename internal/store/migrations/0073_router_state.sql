-- 0073: the state of the router itself (queue 63-66): its flash memory,
-- clock and NTP, the accounts on it (never a password), its DHCP pools and
-- its tunnels - each part with the time it was read (epoch ms).
CREATE TABLE router_state (
  device_id     INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  storage_free  INTEGER, -- bytes
  storage_total INTEGER,
  bad_blocks    REAL,    -- percent; NULL: the router does not say
  storage_at    INTEGER,
  clock_offset  INTEGER, -- seconds the router's clock is ahead of Mayak's
  ntp_enabled   INTEGER,
  ntp_status    TEXT,
  clock_at      INTEGER,
  accounts      TEXT,    -- JSON
  accounts_at   INTEGER,
  pools         TEXT,    -- JSON
  pools_at      INTEGER,
  tunnels       TEXT,    -- JSON
  tunnels_at    INTEGER
);
-- the tunnels watched on a device, chosen by hand: JSON list of their ids
ALTER TABLE devices ADD COLUMN watched_tunnels TEXT;
