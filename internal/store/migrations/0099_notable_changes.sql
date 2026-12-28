-- 0099: changes of a router's configuration that matter for its protection
-- (queue 165), until an admin has seen them. backup_id: the newer of the two
-- copies compared; NULL: an account, which the poll noticed. items: JSON
-- [{"kind": "service-on", "name": "telnet", "line": 12}, ...]
CREATE TABLE notable_changes (
  id          INTEGER PRIMARY KEY,
  device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  at          INTEGER NOT NULL, -- epoch ms
  backup_id   INTEGER REFERENCES backups(id) ON DELETE SET NULL,
  previous_id INTEGER REFERENCES backups(id) ON DELETE SET NULL,
  items       TEXT    NOT NULL,
  seen_by     TEXT,
  seen_at     INTEGER
);
CREATE INDEX notable_changes_device ON notable_changes(device_id, at);
CREATE INDEX notable_changes_backup ON notable_changes(backup_id);
CREATE INDEX notable_changes_previous ON notable_changes(previous_id);
