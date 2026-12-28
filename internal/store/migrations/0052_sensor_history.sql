-- 0052: history of every /system health sensor (SPEC M3.5), as ADR-0003
-- foresaw it: one narrow row per device, sensor and bucket, in the same
-- three tiers as metrics_* (5 min / 1 h / 1 day; same retention). Only
-- sensors with a number and a unit (C, V, A, W, RPM, %); power-supply and
-- fan states are not history. ts: bucket start, epoch ms UTC; no index on
-- ts, the primary key is walked device by device. The sensor is a number
-- from sensor_names: its name in every row made the tiers 3.7 times the size
-- of metrics_* (measured, TestSensorStorageBudget).
CREATE TABLE sensor_names (
  id   INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);

CREATE TABLE sensor_5m (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  sensor    INTEGER NOT NULL REFERENCES sensor_names(id),
  ts        INTEGER NOT NULL,
  sum REAL NOT NULL, n INTEGER NOT NULL, min REAL NOT NULL, max REAL NOT NULL,
  PRIMARY KEY (device_id, sensor, ts)
) WITHOUT ROWID;

CREATE TABLE sensor_1h (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  sensor    INTEGER NOT NULL REFERENCES sensor_names(id),
  ts        INTEGER NOT NULL,
  sum REAL NOT NULL, n INTEGER NOT NULL, min REAL NOT NULL, max REAL NOT NULL,
  PRIMARY KEY (device_id, sensor, ts)
) WITHOUT ROWID;

CREATE TABLE sensor_1d (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  sensor    INTEGER NOT NULL REFERENCES sensor_names(id),
  ts        INTEGER NOT NULL,
  sum REAL NOT NULL, n INTEGER NOT NULL, min REAL NOT NULL, max REAL NOT NULL,
  PRIMARY KEY (device_id, sensor, ts)
) WITHOUT ROWID;
