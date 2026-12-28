-- 0053: traffic history of every running interface (SPEC M3.5), from the
-- byte counters the poller already reads: per bucket the bytes each way and
-- the milliseconds those bytes cover (rate = bytes * 8000 / ms). Tiers (owner's
-- choice 2026-12-16, ADR-0003): 1 min 7 days, 5 min TRAFFIC_RETENTION_DAYS
-- (default 30), 1 h 1 year, 1 day 5 years. The minute rows are slim (no
-- peak: one poll a minute, its rate is the peak); the others keep the
-- highest rate of a minute in them. The interface is a number from
-- iface_names (as sensor_names). ts: bucket start, epoch ms UTC; no index
-- on ts.
CREATE TABLE iface_names (
  id   INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);

CREATE TABLE traffic_1m (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     INTEGER NOT NULL REFERENCES iface_names(id),
  ts        INTEGER NOT NULL,
  rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL,
  PRIMARY KEY (device_id, iface, ts)
) WITHOUT ROWID;

CREATE TABLE traffic_5m (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     INTEGER NOT NULL REFERENCES iface_names(id),
  ts        INTEGER NOT NULL,
  rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL, rx_peak REAL NOT NULL, tx_peak REAL NOT NULL,
  PRIMARY KEY (device_id, iface, ts)
) WITHOUT ROWID;

CREATE TABLE traffic_1h (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     INTEGER NOT NULL REFERENCES iface_names(id),
  ts        INTEGER NOT NULL,
  rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL, rx_peak REAL NOT NULL, tx_peak REAL NOT NULL,
  PRIMARY KEY (device_id, iface, ts)
) WITHOUT ROWID;

CREATE TABLE traffic_1d (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     INTEGER NOT NULL REFERENCES iface_names(id),
  ts        INTEGER NOT NULL,
  rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL, rx_peak REAL NOT NULL, tx_peak REAL NOT NULL,
  PRIMARY KEY (device_id, iface, ts)
) WITHOUT ROWID;
