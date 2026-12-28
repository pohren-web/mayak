-- 0032: the certificates of a router (SPEC M16.7), as last read: when each
-- stops being valid, so the earliest can be shown and warned about.
CREATE TABLE device_certs (
  device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  common_name TEXT,
  expires     INTEGER NOT NULL,  -- epoch ms
  PRIMARY KEY (device_id, name)
);
