-- 0011: device page (SPEC M4.1, M4.3): the router's IP services and its
-- discovery neighbours, as last read (every few minutes).
CREATE TABLE device_services (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name      TEXT    NOT NULL,
  port      INTEGER,
  disabled  INTEGER NOT NULL DEFAULT 0,
  allowed   TEXT,               -- available-from: who may connect; NULL = anyone
  PRIMARY KEY (device_id, name)
) WITHOUT ROWID;

CREATE TABLE device_neighbors (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  interface TEXT,
  address   TEXT,
  mac       TEXT,
  identity  TEXT,
  platform  TEXT,
  board     TEXT,
  version   TEXT
);
CREATE INDEX device_neighbors_device ON device_neighbors(device_id);
