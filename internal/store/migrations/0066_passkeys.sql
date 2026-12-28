-- Passkeys (WebAuthn, SPEC M1.8, queue 23): sign-in without a password, or
-- the second step after it. Only public keys are kept: nothing here is a
-- secret. A passkey belongs to the host name it was made at (rp_id).
CREATE TABLE passkeys (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name          TEXT    NOT NULL,
  rp_id         TEXT    NOT NULL,          -- the host name, e.g. mayak.example.org or localhost
  credential_id BLOB    NOT NULL UNIQUE,
  credential    TEXT    NOT NULL,          -- webauthn.Credential as JSON: public key, flags, sign counter
  clone_warning INTEGER NOT NULL DEFAULT 0, -- the sign counter went back once: refused since
  created_at    INTEGER NOT NULL,          -- epoch ms
  last_used_at  INTEGER                    -- epoch ms
);
CREATE INDEX idx_passkeys_user ON passkeys(user_id);

-- The user handle a passkey carries: random, not the row id or the name.
ALTER TABLE users ADD COLUMN webauthn_id BLOB;
