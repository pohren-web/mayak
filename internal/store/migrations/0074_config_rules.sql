-- 0074: the reference configuration (SPEC M7.12, queue 67): rules "this
-- command must be there" / "must not be there" for every device, a site or a
-- role, compared with the newest complete backup. Nothing is corrected.
CREATE TABLE config_rules (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL COLLATE NOCASE UNIQUE,
  pattern    TEXT NOT NULL,
  must       INTEGER NOT NULL,
  site_id    INTEGER REFERENCES sites(id) ON DELETE CASCADE,
  role       TEXT NOT NULL DEFAULT '',
  enabled    INTEGER NOT NULL DEFAULT 1,
  by_user    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
