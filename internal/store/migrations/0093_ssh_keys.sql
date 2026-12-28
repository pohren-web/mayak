-- 0093: SSH keys Mayak signs in to routers with, instead of a password (queue
-- 118). The private part is encrypted like the passwords and never leaves the
-- server; the public part is installed on the routers by hand.
CREATE TABLE ssh_keys (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  public      TEXT NOT NULL,    -- "ssh-ed25519 AAAA... mayak"
  fingerprint TEXT NOT NULL,    -- SHA256:...
  private_enc TEXT NOT NULL,    -- AES-256-GCM like password_enc; never returned
  created_at  INTEGER NOT NULL, -- epoch ms
  by_user     TEXT NOT NULL
);
-- NULL: the device's password. A key in use cannot be deleted.
ALTER TABLE devices ADD COLUMN ssh_key_id INTEGER REFERENCES ssh_keys(id) ON DELETE RESTRICT;
CREATE INDEX idx_devices_ssh_key ON devices(ssh_key_id) WHERE ssh_key_id IS NOT NULL;
