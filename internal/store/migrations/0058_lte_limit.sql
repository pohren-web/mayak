-- 0058: an LTE data plan per device (SPEC M4.8): the month's limit in MB
-- (NULL = none) and the share of it at which to warn first (percent,
-- NULL = 80). lte_warnings: what was told, once a month a stage.
ALTER TABLE devices ADD COLUMN lte_limit_mb INTEGER;
ALTER TABLE devices ADD COLUMN lte_warn_pct INTEGER;
CREATE TABLE lte_warnings (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  month     TEXT NOT NULL,     -- 2026-12
  stage     TEXT NOT NULL,     -- warning | limit
  at        INTEGER NOT NULL,  -- epoch ms
  PRIMARY KEY (device_id, month, stage)
);
