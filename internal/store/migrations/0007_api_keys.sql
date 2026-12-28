-- 0007: API keys (SPEC M1.9). Issued by a superadmin, role at most admin,
-- their own site scope, optional expiry. The key is shown once; only its
-- SHA-256 is stored. Times are epoch milliseconds.
CREATE TABLE api_keys (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT    NOT NULL,
  key_hash     TEXT    NOT NULL UNIQUE,
  prefix       TEXT    NOT NULL,              -- first characters, to recognise the key in lists
  role         TEXT    NOT NULL,              -- viewer | operator | admin
  scope_mode   TEXT    NOT NULL DEFAULT 'all', -- all | sites (api_key_sites)
  created_by   TEXT,                          -- username of the issuing superadmin
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER,                       -- NULL = does not expire
  last_used_at INTEGER,
  last_used_ip TEXT
);

CREATE TABLE api_key_sites (
  key_id  INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  PRIMARY KEY (key_id, site_id)
);
