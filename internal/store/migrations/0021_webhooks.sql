-- 0021: webhooks (SPEC M10). The address is encrypted like the headers and
-- the signing secret: a Discord or ntfy address carries its own token. The
-- list shows only url_hint (scheme://host/…) and the header names.
CREATE TABLE webhooks (
  id             INTEGER PRIMARY KEY,
  name           TEXT    NOT NULL,
  format         TEXT    NOT NULL,           -- json, ntfy, discord, custom
  url_enc        TEXT    NOT NULL,
  url_hint       TEXT    NOT NULL,
  method         TEXT    NOT NULL DEFAULT 'POST',
  headers_enc    TEXT,                       -- custom: encrypted JSON {name: value}
  header_names   TEXT    NOT NULL DEFAULT '[]',
  body_template  TEXT,                       -- custom
  secret_enc     TEXT,                       -- HMAC-SHA256 key
  events         TEXT    NOT NULL,           -- JSON [event]
  site_ids       TEXT,                       -- JSON [site id]; NULL = every site (unrestricted admins only)
  tags           TEXT    NOT NULL DEFAULT '[]', -- JSON [tag]: a device with any of them
  hold_offline_s INTEGER NOT NULL DEFAULT 0, -- an offline router must stay so this long before it is told
  enabled        INTEGER NOT NULL DEFAULT 1,
  created_by     TEXT    NOT NULL,
  created_at     INTEGER NOT NULL,           -- epoch ms
  updated_at     INTEGER NOT NULL,
  last_at        INTEGER,                    -- the last delivery
  last_status    TEXT,                       -- ok, failed
  last_error     TEXT
);
