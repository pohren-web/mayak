-- 0089: departments and the plan of the network map (queue 109, 110).
-- A department of a site (0: the devices without one). words: what the names
-- of its computers and the comments of its ports begin with, a JSON list.
CREATE TABLE map_groups (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL,
  name    TEXT NOT NULL,
  words   TEXT NOT NULL
);
CREATE INDEX map_groups_site ON map_groups (site_id);

-- Said by hand: everything on a device (iface = '') or on one port of it, or
-- one MAC address in a site.
CREATE TABLE map_group_ports (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  group_id  INTEGER NOT NULL REFERENCES map_groups(id) ON DELETE CASCADE,
  PRIMARY KEY (device_id, iface)
) WITHOUT ROWID;
CREATE TABLE map_group_things (
  site_id  INTEGER NOT NULL,
  mac      TEXT NOT NULL,
  group_id INTEGER NOT NULL REFERENCES map_groups(id) ON DELETE CASCADE,
  PRIMARY KEY (site_id, mac)
) WITHOUT ROWID;

-- The picture under the map of a view ("site:1", "none", "all"): PNG or JPEG.
-- The places on it are in topology_layout as "<view>:plan".
CREATE TABLE map_plans (
  view       TEXT PRIMARY KEY,
  mime       TEXT NOT NULL,
  width      INTEGER NOT NULL,
  height     INTEGER NOT NULL,
  image      BLOB NOT NULL,
  updated_at INTEGER NOT NULL -- epoch ms
);
