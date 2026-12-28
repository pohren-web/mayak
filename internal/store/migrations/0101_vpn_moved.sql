-- 0101: whom an admin has moved off the old VPN of a router (queue 185). A
-- table of its own: vpn_users is written anew with every reading.
CREATE TABLE vpn_moved (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name      TEXT    NOT NULL,
  at        INTEGER NOT NULL, -- epoch ms
  by_user   TEXT    NOT NULL,
  PRIMARY KEY (device_id, name)
) WITHOUT ROWID;
