-- 0020: presets (SPEC M6.8): a named filter in the filter language of M6.1,
-- to pick the same routers again — for commands, upgrades and schedules. A
-- filter, not a list: a router added later that matches is in it. Shared by
-- operators and admins; names unique regardless of case.
CREATE TABLE presets (
  id         INTEGER PRIMARY KEY,
  name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  filter     TEXT    NOT NULL,
  created_by TEXT    NOT NULL,
  updated_by TEXT    NOT NULL,
  created_at INTEGER NOT NULL, -- epoch ms
  updated_at INTEGER NOT NULL
);
