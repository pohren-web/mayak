-- 0002: explicit site-scope mode (REVIEW SEC-13) and pinned SSH host keys (SEC-5).

-- 'all' = every site; 'sites' = only the sites listed in user_sites, so a
-- user whose last site is deleted sees nothing instead of everything.
ALTER TABLE users ADD COLUMN scope_mode TEXT NOT NULL DEFAULT 'all';
UPDATE users SET scope_mode = 'sites' WHERE id IN (SELECT DISTINCT user_id FROM user_sites);

-- SHA256 fingerprint of the device's SSH host key, pinned on first use; a
-- different key stops polling with status 'key-changed'.
ALTER TABLE devices ADD COLUMN ssh_host_key TEXT;
-- Why the last poll was not 'online' (shown in the UI, never contains secrets).
ALTER TABLE devices ADD COLUMN last_error TEXT;
