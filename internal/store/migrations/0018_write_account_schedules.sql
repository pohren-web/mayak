-- 0018: an account for changes per device (optional; commands, device
-- actions, upgrades — polling keeps its own, often read-only, account), and
-- scheduled upgrades (SPEC M6.8) with the plan pinned when scheduled.
ALTER TABLE devices ADD COLUMN write_username TEXT;
ALTER TABLE devices ADD COLUMN write_password_enc TEXT; -- AES-256-GCM like password_enc; never returned

CREATE TABLE upgrade_schedules (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
  username    TEXT    NOT NULL,
  note        TEXT,
  run_at      INTEGER NOT NULL,          -- epoch ms, UTC
  plan        TEXT    NOT NULL,          -- JSON [{deviceId, name, from, to, channel}]: versions pinned when scheduled
  stop_after  INTEGER NOT NULL,
  status      TEXT    NOT NULL,          -- pending, running, done, stopped, failed, cancelled
  reason      TEXT,
  run_id      INTEGER REFERENCES command_runs(id) ON DELETE SET NULL,
  created_at  INTEGER NOT NULL,
  started_at  INTEGER,
  finished_at INTEGER
);
CREATE INDEX upgrade_schedules_due ON upgrade_schedules(status, run_at);
