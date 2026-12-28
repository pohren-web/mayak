-- 0055: webhooks that leave some routers out by tag, and reminders while a
-- router stays down (event device.still-offline, every remind_offline_h
-- hours after it was last seen). webhook_reminded keeps the last reminder
-- sent, so a restart neither repeats nor loses one.
ALTER TABLE webhooks ADD COLUMN exclude_tags TEXT NOT NULL DEFAULT '[]';
ALTER TABLE webhooks ADD COLUMN remind_offline_h INTEGER NOT NULL DEFAULT 24;

CREATE TABLE webhook_reminded (
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  last_at    INTEGER NOT NULL, -- epoch ms: the reminder slot last told
  PRIMARY KEY (webhook_id, device_id)
) WITHOUT ROWID;
