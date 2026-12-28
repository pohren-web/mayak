-- 0043: log rules (SPEC M17.4): a text or a regular expression, a topic, a
-- severity and a scope (site, tag, device), fired when count lines arrive
-- within minutes from one device; quiet for that device afterwards. What a
-- rule fired on is kept (the newest 1000 firings).
CREATE TABLE log_rules (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  pattern    TEXT NOT NULL,
  regex      INTEGER NOT NULL DEFAULT 0,
  topic      TEXT NOT NULL DEFAULT '',
  severity   INTEGER NOT NULL DEFAULT 7,
  site_id    INTEGER REFERENCES sites(id) ON DELETE CASCADE,
  tag        TEXT NOT NULL DEFAULT '',
  device_id  INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  count      INTEGER NOT NULL,
  minutes    INTEGER NOT NULL,
  quiet      INTEGER NOT NULL DEFAULT 0,
  enabled    INTEGER NOT NULL DEFAULT 1,
  by_user    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE log_rule_fires (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id   INTEGER NOT NULL REFERENCES log_rules(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  at        INTEGER NOT NULL,
  lines     INTEGER NOT NULL,
  sample    TEXT NOT NULL
);
CREATE INDEX idx_log_rule_fires_rule ON log_rule_fires(rule_id, at);
