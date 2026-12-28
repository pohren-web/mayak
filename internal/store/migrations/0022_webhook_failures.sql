-- 0022: webhook retries and dead letters (SPEC M10, our improvement). A
-- delivery that failed waits here for its next attempt (next_at), or — given
-- up, or on a webhook without retries — stays as a dead letter (next_at NULL)
-- to be read, sent again or cleared. Kept in the database: a restart of
-- Mayak loses no retry.
ALTER TABLE webhooks ADD COLUMN retry INTEGER NOT NULL DEFAULT 0;

CREATE TABLE webhook_failures (
  id         INTEGER PRIMARY KEY,
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  event      TEXT    NOT NULL, -- JSON: type, at, deviceId, summary, data
  event_type TEXT    NOT NULL,
  summary    TEXT    NOT NULL,
  attempts   INTEGER NOT NULL,
  next_at    INTEGER,          -- epoch ms; NULL: a dead letter
  last_error TEXT    NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX webhook_failures_webhook ON webhook_failures(webhook_id, id);
CREATE INDEX webhook_failures_due ON webhook_failures(next_at) WHERE next_at IS NOT NULL;
