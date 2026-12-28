-- 0092: a scan of addresses once a day (queue 116): at most one plan, set by
-- an admin of every site; none = nothing is scanned by itself.
CREATE TABLE scan_plan (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  ranges     TEXT NOT NULL,
  ssh        INTEGER NOT NULL,
  https      INTEGER NOT NULL,
  http       INTEGER NOT NULL,
  hour       INTEGER NOT NULL,             -- 0 to 23, the clock of the computer Mayak runs on
  by_user    TEXT NOT NULL,
  last_day   TEXT NOT NULL,                -- YYYY-MM-DD of the last run; '': not yet
  last_at    INTEGER NOT NULL DEFAULT 0,   -- epoch ms
  last_found INTEGER NOT NULL DEFAULT 0,   -- RouterOS that is no device here
  last_new   INTEGER NOT NULL DEFAULT 0    -- of these, told for the first time
);
-- What was told already, so that it is told once.
CREATE TABLE scan_told (
  address    TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL, -- epoch ms
  last_seen  INTEGER NOT NULL
) WITHOUT ROWID;
