-- When a tunnel (WireGuard peer, IPsec policy) went down and came back (SPEC
-- M12, queue 209). first: the row that tells since when Mayak remembers it, as
-- it was then (one a tunnel, kept); 2: it was gone from the router and is back.
-- Read from the same answers as router_state.tunnels: no router is
-- asked anything new.
CREATE TABLE tunnel_events (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  tunnel    TEXT    NOT NULL,          -- TunnelSnap.id
  at        INTEGER NOT NULL,          -- epoch ms
  up        INTEGER NOT NULL,
  first     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (device_id, tunnel, at)
) WITHOUT ROWID;

INSERT OR IGNORE INTO tunnel_events (device_id, tunnel, at, up, first)
  SELECT r.device_id, json_extract(x.value, '$.id'), CAST(strftime('%s', 'now') AS INTEGER) * 1000, json_extract(x.value, '$.up'), 1
  FROM router_state r, json_each(CASE WHEN json_valid(r.tunnels) AND json_type(r.tunnels, '$[0]') = 'object' THEN r.tunnels ELSE '[]' END) x -- whatever is stored, the start does not fail
  WHERE json_extract(x.value, '$.id') IS NOT NULL;
