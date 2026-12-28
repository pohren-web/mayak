-- 0008: syslog (SPEC M8). Received messages, and the addresses each device
-- answers from (its interface addresses, refreshed on every poll) that tell
-- which device sent a message.
CREATE TABLE logs (
  id        INTEGER PRIMARY KEY,
  ts        INTEGER NOT NULL,          -- received by the server, epoch ms UTC
  device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE, -- NULL: the sender was not recognised
  src       TEXT    NOT NULL,          -- source address
  severity  INTEGER NOT NULL,          -- 0 emergency .. 7 debug (RFC 5424)
  facility  INTEGER,
  host      TEXT,                      -- host name from the message header, if any
  topics    TEXT,                      -- RouterOS topics, e.g. system,info,account
  message   TEXT    NOT NULL
);
CREATE INDEX logs_device ON logs(device_id, id);
CREATE INDEX logs_ts ON logs(ts);

CREATE TABLE device_addresses (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  address   TEXT    NOT NULL,
  PRIMARY KEY (device_id, address)
) WITHOUT ROWID;
CREATE INDEX device_addresses_address ON device_addresses(address);
