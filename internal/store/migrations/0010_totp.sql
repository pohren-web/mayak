-- 0010: two-factor sign-in with TOTP (SPEC M1.7). Secrets encrypted like
-- router passwords; backup codes stored only as SHA-256 hashes, one use each.
ALTER TABLE users ADD COLUMN totp_secret TEXT;      -- encrypted; NULL = 2FA off
ALTER TABLE users ADD COLUMN totp_pending TEXT;     -- encrypted; set up but not confirmed yet
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0; -- a code is accepted once

CREATE TABLE user_backup_codes (
  user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT    NOT NULL,
  PRIMARY KEY (user_id, code_hash)
) WITHOUT ROWID;
