-- 0063: the last probe of each uplink (SPEC M16.3): the router pinged the
-- targets out of the interface. state: answers | silent | unknown.
CREATE TABLE uplink_probes (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  state     TEXT NOT NULL,
  target    TEXT,
  sent      INTEGER,
  received  INTEGER,
  error     TEXT,
  at        INTEGER NOT NULL,
  PRIMARY KEY (device_id, iface)
);
