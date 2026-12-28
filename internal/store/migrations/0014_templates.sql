-- 0014: templates (SPEC M6.5): commands, or a script for /system script,
-- shared by the operators and admins. Times are epoch ms.
CREATE TABLE templates (
  id          INTEGER PRIMARY KEY,
  name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  kind        TEXT    NOT NULL CHECK (kind IN ('commands', 'script')),
  description TEXT,
  body        TEXT    NOT NULL,
  script_name TEXT,                  -- kind 'script': its name on the router
  created_by  TEXT    NOT NULL,
  updated_by  TEXT    NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
