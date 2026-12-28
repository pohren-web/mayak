-- The usual speed of each uplink (queue 41, SPEC M4.1): the highest speed
-- it ran at lately, so that a port report can say "this uplink is below its
-- speed" (a provider port or a cable that fell back to 100M). A row is
-- raised whenever the uplink runs at least as fast, and lowered only when
-- the highest one was last seen more than 30 days ago.
CREATE TABLE uplink_speeds (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  best      TEXT NOT NULL,    -- as RouterOS writes it: 1Gbps, 100Mbps (the simulator: 1G)
  best_mbps REAL NOT NULL,
  seen_at   INTEGER NOT NULL, -- epoch ms: when it last ran at best
  PRIMARY KEY (device_id, iface)
);
