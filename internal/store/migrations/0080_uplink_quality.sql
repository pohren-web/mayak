-- 0080: how well an uplink carries (queue 92, SPEC M16.3): the pings of the
-- probe, their loss, delay (RTT) and jitter (the mean difference between two
-- replies one after the other), in ms.
-- The last probe also keeps its delay and jitter.
ALTER TABLE uplink_probes ADD COLUMN rtt_ms REAL;
ALTER TABLE uplink_probes ADD COLUMN jitter_ms REAL;

-- One row a probe (hourly = 0, ts: when it ran; kept 7 days) and one a clock
-- hour (hourly = 1, ts: its start; kept as long as uplink_traffic). A probe
-- nobody answered is counted in `silent`, its pings not in `sent`: loss is
-- told of the time the provider carried at all. ts: epoch ms UTC.
CREATE TABLE uplink_quality (
  device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface      TEXT NOT NULL,
  hourly     INTEGER NOT NULL,
  ts         INTEGER NOT NULL,
  probes     INTEGER NOT NULL,
  silent     INTEGER NOT NULL,
  sent       INTEGER NOT NULL,
  received   INTEGER NOT NULL,
  rtt_sum    REAL NOT NULL, -- of the timed replies
  rtt_n      INTEGER NOT NULL,
  rtt_min    REAL,
  rtt_max    REAL,
  jitter_sum REAL NOT NULL, -- of the pairs of replies
  jitter_n   INTEGER NOT NULL,
  PRIMARY KEY (device_id, iface, hourly, ts)
) WITHOUT ROWID;
