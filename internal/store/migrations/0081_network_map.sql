-- 0081: the network map (SPEC M12, queue 96-100).
-- What discovery says besides who the neighbour is: the protocols it was
-- heard with (LLDP goes no further than one cable, MNDP and CDP pass
-- switches), its port at the other end and what it says it is.
ALTER TABLE device_neighbors ADD COLUMN found_by TEXT;
ALTER TABLE device_neighbors ADD COLUMN remote_port TEXT;
ALTER TABLE device_neighbors ADD COLUMN caps TEXT;

-- The tables of a device (bridge hosts and ports, leases, ARP) are read every
-- few minutes; they are not stored, only what they say. Times: epoch ms.
CREATE TABLE map_reads (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  read_at   INTEGER, -- the last one that worked
  tried_at  INTEGER NOT NULL,
  error     TEXT     -- of the last one; NULL: it worked
);

-- A bridge port: its STP role and the FCS errors its counter shows. fcs_base:
-- the counter a day or two ago, fcs_next: at fcs_at, the base after a day.
CREATE TABLE map_ports (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  role      TEXT,
  macs      INTEGER NOT NULL DEFAULT 0, -- MAC addresses on it at the last read
  fcs       INTEGER,
  fcs_base  INTEGER,
  fcs_next  INTEGER,
  fcs_at    INTEGER,
  PRIMARY KEY (device_id, iface)
) WITHOUT ROWID;

-- On which bridge port a device has the MAC address of another one.
CREATE TABLE map_sees (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  other_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  PRIMARY KEY (device_id, iface, other_id)
) WITHOUT ROWID;

-- What is connected: one row for a MAC address in a site, at the port (or the
-- access point: wifi = 1) nearest to it. Kept map.keep_days after it was last
-- seen, so that what is switched off is still known.
CREATE TABLE map_hosts (
  device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  mac        TEXT NOT NULL,
  iface      TEXT NOT NULL,
  wifi       INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, -- at this place
  last_seen  INTEGER NOT NULL,
  online     INTEGER NOT NULL DEFAULT 1, -- seen at one of the last two reads
  addresses  TEXT, -- comma-separated
  name       TEXT, -- the name it told the DHCP server or its neighbours
  comment    TEXT, -- of its lease
  class      TEXT, -- DHCP class id, or what it says it is (LLDP)
  vlans      TEXT,
  ssid       TEXT,
  signal     INTEGER,
  PRIMARY KEY (device_id, mac)
) WITHOUT ROWID;
CREATE INDEX map_hosts_mac ON map_hosts (mac);

-- Said by hand: the name and the type of a MAC address in a site (0: the
-- devices without one), and what a port leads to.
CREATE TABLE map_names (
  site_id INTEGER NOT NULL,
  mac     TEXT NOT NULL,
  name    TEXT,
  kind    TEXT,
  PRIMARY KEY (site_id, mac)
) WITHOUT ROWID;
CREATE TABLE map_port_kinds (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  kind      TEXT NOT NULL,
  PRIMARY KEY (device_id, iface)
) WITHOUT ROWID;
