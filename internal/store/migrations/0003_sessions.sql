-- 0003: server-side sessions (REVIEW SEC-2) and forced password change (SEC-4).

-- Set for the default admin/admin account; until cleared, every API except
-- /auth/me, /auth/password and /auth/logout answers 403 password_change_required.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;

-- One row per signed-in client. Tokens are random and stored only as SHA-256
-- hashes; revoking = deleting the row (password change, logout, reuse of a
-- rotated refresh token). Times are epoch milliseconds (REVIEW BUG-9).
CREATE TABLE sessions (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  access_hash       TEXT    NOT NULL UNIQUE,
  refresh_hash      TEXT    NOT NULL UNIQUE,
  prev_refresh_hash TEXT,                 -- refresh token rotated out last: presenting it again = theft
  access_expires    INTEGER NOT NULL,
  refresh_expires   INTEGER NOT NULL,
  rotated_at        INTEGER NOT NULL,
  created_at        INTEGER NOT NULL,
  last_used_at      INTEGER NOT NULL,
  ip                TEXT,
  user_agent        TEXT
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_prev ON sessions(prev_refresh_hash);
