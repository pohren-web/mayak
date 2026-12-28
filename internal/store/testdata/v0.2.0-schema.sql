-- mayak schema (core MVP: users, sites, devices, metrics, interfaces, activity)
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'viewer', -- superadmin|admin|operator|viewer
  full_name     TEXT,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Non-superadmin users may be scoped to specific sites. No rows = unrestricted.
CREATE TABLE IF NOT EXISTS user_sites (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, site_id)
);

CREATE TABLE IF NOT EXISTS sites (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE,
  location    TEXT,
  description TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS devices (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT NOT NULL,
  host            TEXT NOT NULL,
  site_id         INTEGER REFERENCES sites(id) ON DELETE SET NULL,
  method          TEXT NOT NULL DEFAULT 'ssh',  -- ssh|rest|snmp
  ssh_port        INTEGER NOT NULL DEFAULT 22,
  api_port        INTEGER NOT NULL DEFAULT 443,
  snmp_community  TEXT,
  username        TEXT,
  password_enc    TEXT,                          -- AES-256-GCM
  poll_interval_ms INTEGER,                       -- null = global default
  enabled         INTEGER NOT NULL DEFAULT 1,
  notes           TEXT,
  tags            TEXT NOT NULL DEFAULT '[]',    -- JSON array
  -- live/last-known status
  status          TEXT NOT NULL DEFAULT 'unknown', -- online|offline|unknown
  routeros        TEXT,
  channel         TEXT,
  board           TEXT,
  architecture    TEXT,
  serial          TEXT,
  software_id     TEXT,
  device_mode     TEXT,
  read_only       INTEGER NOT NULL DEFAULT 0,
  cpu             REAL,
  memory          REAL,
  temperature     REAL,
  voltage         REAL,
  uptime          TEXT,
  last_check      TEXT,
  last_seen       TEXT,
  created_at      TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_devices_site ON devices(site_id);

-- Time-series samples (CPU/memory ride the regular poll; sensors every 5 min).
CREATE TABLE IF NOT EXISTS metrics (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts        TEXT NOT NULL DEFAULT (datetime('now')),
  metric    TEXT NOT NULL,   -- cpu|memory|temperature|voltage|fan|...
  value     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metrics_dev_metric_ts ON metrics(device_id, metric, ts);

-- Latest interface snapshot per device (replaced each poll).
CREATE TABLE IF NOT EXISTS interfaces (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name      TEXT NOT NULL,
  type      TEXT,            -- ether|sfp|bridge|vlan|bond|wifi|wireguard|eoip|gre|pppoe
  running   INTEGER NOT NULL DEFAULT 0,
  disabled  INTEGER NOT NULL DEFAULT 0,
  speed     TEXT,
  mac       TEXT,
  rx_bps    REAL,
  tx_bps    REAL,
  poe_watts REAL,
  vlan_role TEXT,            -- access|trunk|null
  vlan_ids  TEXT,            -- JSON array
  neighbor  TEXT,
  UNIQUE(device_id, name)
);

CREATE TABLE IF NOT EXISTS activity (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts        TEXT NOT NULL DEFAULT (datetime('now')),
  user_id   INTEGER,
  username  TEXT,
  action    TEXT NOT NULL,
  target    TEXT,
  detail    TEXT
);
CREATE INDEX IF NOT EXISTS idx_activity_ts ON activity(ts);

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT
);
