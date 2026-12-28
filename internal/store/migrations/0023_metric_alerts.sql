-- 0023: metric threshold alerts (SPEC M3.7). A device may have its own
-- limits, JSON {"cpu": 80, "memory": 0, "temperature": 70} — 0 switches the
-- alert off for it, a missing key takes the global limit (Settings page).
-- An alert that fired stays here until the metric recovers, so a restart of
-- Mayak neither fires it again nor forgets to tell the recovery.
ALTER TABLE devices ADD COLUMN thresholds TEXT;

CREATE TABLE metric_alerts (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  metric    TEXT    NOT NULL, -- cpu, memory, temperature
  value     REAL    NOT NULL, -- when it fired
  threshold INTEGER NOT NULL,
  since     INTEGER NOT NULL, -- epoch ms
  PRIMARY KEY (device_id, metric)
) WITHOUT ROWID;
