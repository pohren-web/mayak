-- 0054: an offline router (or an uplink down) held back by a webhook's hold
-- time, until told or cancelled by its return. Kept in the database: a
-- restart of Mayak (every update is one) no longer forgets it, so an outage
-- that began just before the restart is still told.
CREATE TABLE webhook_held (
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface      TEXT    NOT NULL DEFAULT '', -- the uplink; '' for the router itself
  event      TEXT    NOT NULL,            -- JSON: type, at, deviceId, summary, data
  due_at     INTEGER NOT NULL,            -- epoch ms: told then, unless back
  PRIMARY KEY (webhook_id, device_id, iface)
) WITHOUT ROWID;
