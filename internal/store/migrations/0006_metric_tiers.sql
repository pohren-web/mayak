-- 0006: metric history per ADR-0003 (REVIEW PERF-1). Instead of one row per
-- metric per poll: one wide row per device per 5 minutes, rolled up to hours
-- and days. For every metric a row keeps the sum and the number of samples
-- (average = sum / n) and the extremes, so rollups stay exact.
-- ts: start of the bucket, epoch milliseconds UTC. No index on ts (it would
-- add ~16 % to the size): rollups and pruning walk the primary key device by
-- device, the rollup position is kept in settings.
CREATE TABLE metrics_5m (
  device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts              INTEGER NOT NULL,
  cpu_sum         REAL, cpu_n         INTEGER NOT NULL DEFAULT 0, cpu_min         REAL, cpu_max         REAL,
  memory_sum      REAL, memory_n      INTEGER NOT NULL DEFAULT 0, memory_min      REAL, memory_max      REAL,
  temperature_sum REAL, temperature_n INTEGER NOT NULL DEFAULT 0, temperature_min REAL, temperature_max REAL,
  voltage_sum     REAL, voltage_n     INTEGER NOT NULL DEFAULT 0, voltage_min     REAL, voltage_max     REAL,
  PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;

CREATE TABLE metrics_1h (
  device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts              INTEGER NOT NULL,
  cpu_sum         REAL, cpu_n         INTEGER NOT NULL DEFAULT 0, cpu_min         REAL, cpu_max         REAL,
  memory_sum      REAL, memory_n      INTEGER NOT NULL DEFAULT 0, memory_min      REAL, memory_max      REAL,
  temperature_sum REAL, temperature_n INTEGER NOT NULL DEFAULT 0, temperature_min REAL, temperature_max REAL,
  voltage_sum     REAL, voltage_n     INTEGER NOT NULL DEFAULT 0, voltage_min     REAL, voltage_max     REAL,
  PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;

CREATE TABLE metrics_1d (
  device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts              INTEGER NOT NULL,
  cpu_sum         REAL, cpu_n         INTEGER NOT NULL DEFAULT 0, cpu_min         REAL, cpu_max         REAL,
  memory_sum      REAL, memory_n      INTEGER NOT NULL DEFAULT 0, memory_min      REAL, memory_max      REAL,
  temperature_sum REAL, temperature_n INTEGER NOT NULL DEFAULT 0, temperature_min REAL, temperature_max REAL,
  voltage_sum     REAL, voltage_n     INTEGER NOT NULL DEFAULT 0, voltage_min     REAL, voltage_max     REAL,
  PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;

-- The samples stored so far become 5-minute buckets (the hour and day tiers
-- are rolled up by the server at start).
INSERT INTO metrics_5m (device_id, ts,
  cpu_sum, cpu_n, cpu_min, cpu_max, memory_sum, memory_n, memory_min, memory_max,
  temperature_sum, temperature_n, temperature_min, temperature_max, voltage_sum, voltage_n, voltage_min, voltage_max)
SELECT device_id, (CAST(strftime('%s', ts) AS INTEGER) / 300) * 300000 AS bucket,
  SUM(CASE WHEN metric = 'cpu' THEN value END), COUNT(CASE WHEN metric = 'cpu' THEN 1 END),
  MIN(CASE WHEN metric = 'cpu' THEN value END), MAX(CASE WHEN metric = 'cpu' THEN value END),
  SUM(CASE WHEN metric = 'memory' THEN value END), COUNT(CASE WHEN metric = 'memory' THEN 1 END),
  MIN(CASE WHEN metric = 'memory' THEN value END), MAX(CASE WHEN metric = 'memory' THEN value END),
  SUM(CASE WHEN metric = 'temperature' THEN value END), COUNT(CASE WHEN metric = 'temperature' THEN 1 END),
  MIN(CASE WHEN metric = 'temperature' THEN value END), MAX(CASE WHEN metric = 'temperature' THEN value END),
  SUM(CASE WHEN metric = 'voltage' THEN value END), COUNT(CASE WHEN metric = 'voltage' THEN 1 END),
  MIN(CASE WHEN metric = 'voltage' THEN value END), MAX(CASE WHEN metric = 'voltage' THEN value END)
FROM metrics
WHERE metric IN ('cpu', 'memory', 'temperature', 'voltage') AND ts IS NOT NULL
  AND device_id IN (SELECT id FROM devices) -- samples of deleted devices (no cascade in old files)
GROUP BY device_id, bucket;

DROP TABLE metrics;
