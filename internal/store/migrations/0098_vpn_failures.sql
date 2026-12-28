-- 0098: what the webhooks were told of a silent log (queue 163), and refused
-- VPN logins (queue 164).

-- the last_at of the silence that was told; NULL: none is open
ALTER TABLE log_seen ADD COLUMN told_at INTEGER;

-- refused PPP logins a router wrote to its log, counted by the hour. name and
-- addr are what the log says: '' = not known, or more than are kept apart.
CREATE TABLE vpn_failures (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  hour      INTEGER NOT NULL, -- epoch hours
  kind      TEXT    NOT NULL, -- pptp, l2tp, sstp, ovpn, pppoe, ppp
  name      TEXT    NOT NULL,
  addr      TEXT    NOT NULL,
  n         INTEGER NOT NULL,
  last_at   INTEGER NOT NULL, -- epoch ms
  PRIMARY KEY (device_id, hour, kind, name, addr)
) WITHOUT ROWID;
