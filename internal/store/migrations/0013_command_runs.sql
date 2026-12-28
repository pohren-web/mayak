-- 0013: bulk commands (SPEC M6.1–M6.4, ADR-0005): one row per run, one per
-- device of the run. Output is private to the user who started the run. The
-- run-as password is never stored; only the user name.
CREATE TABLE command_runs (
  id              INTEGER PRIMARY KEY,
  user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
  username        TEXT    NOT NULL,
  command         TEXT    NOT NULL,
  run_as          TEXT,                  -- run-as user name, NULL = the stored accounts
  stop_after      INTEGER NOT NULL,      -- failures that stop the run (0 = no limit by count)
  stop_percent    INTEGER NOT NULL,      -- failures, % of the run, that stop it (0 = no limit)
  check_reachable INTEGER NOT NULL,      -- a fresh login after each device
  status          TEXT    NOT NULL,      -- running, done, stopped, interrupted
  stop_reason     TEXT,
  total           INTEGER NOT NULL,
  ok              INTEGER NOT NULL DEFAULT 0,
  failed          INTEGER NOT NULL DEFAULT 0,
  held            INTEGER NOT NULL DEFAULT 0,
  started_at      INTEGER NOT NULL,      -- epoch ms
  finished_at     INTEGER
);
CREATE INDEX command_runs_user ON command_runs(user_id, id);

CREATE TABLE command_results (
  run_id      INTEGER NOT NULL REFERENCES command_runs(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,          -- order of the run
  device_id   INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  device_name TEXT    NOT NULL,
  status      TEXT    NOT NULL,          -- pending, running, ok, failed, held
  output      TEXT,                      -- at most 64 KB
  error       TEXT,
  started_at  INTEGER,
  finished_at INTEGER,
  PRIMARY KEY (run_id, seq)
) WITHOUT ROWID;
