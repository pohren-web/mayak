-- 0027: the CVEs of MikroTik RouterOS from NVD (SPEC M9.1). Replaced by each
-- daily pull; first_seen tells a new one (the webhook event cve.new).
CREATE TABLE cves (
  id         TEXT PRIMARY KEY,     -- CVE-2026-67278
  published  TEXT NOT NULL,        -- as NVD writes it (UTC)
  modified   TEXT NOT NULL,
  data       TEXT NOT NULL,        -- JSON: description, score, RouterOS version ranges, references
  first_seen INTEGER NOT NULL      -- epoch ms
);
