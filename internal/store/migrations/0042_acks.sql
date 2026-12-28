-- 0042: acknowledged issues (SPEC M17.3). An item the dashboard or the
-- Security page raises - kind, device and what on it (ref: a CVE id, a
-- service, a certificate, a metric; "" for the device itself) - can be
-- acknowledged with a reason: until a time (1-30 days), or, for the patch
-- gap, until a newer release (release: the newest fix seen when it was
-- acknowledged; a newer one brings the item back). Who and when are kept.
CREATE TABLE acks (
  kind      TEXT NOT NULL,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ref       TEXT NOT NULL DEFAULT '',
  reason    TEXT NOT NULL,
  by_user   TEXT NOT NULL,
  at        INTEGER NOT NULL,  -- epoch ms
  until     INTEGER,           -- epoch ms; NULL: until a newer release
  release   TEXT,
  PRIMARY KEY (kind, device_id, ref)
) WITHOUT ROWID;
