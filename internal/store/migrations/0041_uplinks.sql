-- 0041: uplinks (SPEC M17.2). An uplink is an interface whose comment names
-- the provider (a word of the setting uplinks.words, by default WAN and ISP)
-- or one picked per device (devices.uplinks, a JSON array of interface
-- names; NULL = by comment). Its traffic is kept per clock hour from the
-- interface byte counters: bytes in each direction, the seconds those bytes
-- cover (an average over the hours that were polled), and the highest rate
-- between two polls (the peak). ts: start of the hour, epoch ms UTC.
ALTER TABLE devices ADD COLUMN uplinks TEXT;
ALTER TABLE interfaces ADD COLUMN comment TEXT;
ALTER TABLE interfaces ADD COLUMN addresses TEXT; -- JSON array, address/prefix as the router has it
ALTER TABLE interfaces ADD COLUMN uplink INTEGER NOT NULL DEFAULT 0;

CREATE TABLE uplink_traffic (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  iface     TEXT NOT NULL,
  ts        INTEGER NOT NULL,
  rx_bytes  INTEGER NOT NULL DEFAULT 0,
  tx_bytes  INTEGER NOT NULL DEFAULT 0,
  secs      REAL NOT NULL DEFAULT 0,
  rx_peak   REAL,
  tx_peak   REAL,
  PRIMARY KEY (device_id, iface, ts)
) WITHOUT ROWID;
