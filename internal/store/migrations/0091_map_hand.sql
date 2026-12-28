-- 0091: the network map corrected by hand (queue 114): a line between two
-- devices where Mayak sees no cable, and a name of one's own on the map.
CREATE TABLE map_lines (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  a_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  b_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, -- a_id < b_id
  a_port     TEXT NOT NULL, -- '': not said
  b_port     TEXT NOT NULL,
  note       TEXT NOT NULL,
  created_at INTEGER NOT NULL -- epoch ms
);
CREATE INDEX map_lines_a ON map_lines (a_id);
CREATE INDEX map_lines_b ON map_lines (b_id);

-- iface '': the device; else the unmanaged switch Mayak found behind that port.
CREATE TABLE map_node_names (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  name      TEXT NOT NULL,
  PRIMARY KEY (device_id, iface)
) WITHOUT ROWID;
