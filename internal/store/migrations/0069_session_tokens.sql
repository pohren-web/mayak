-- Sign-in sessions, audit D24 and D27.
-- Every browser tab holds an access token of its own: a tab that refreshes
-- must not end the token of the tab next to it.
CREATE TABLE session_access (
  access_hash TEXT    PRIMARY KEY,
  session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  expires     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX idx_session_access_session ON session_access(session_id);
INSERT INTO session_access (access_hash, session_id, expires) SELECT access_hash, id, access_expires FROM sessions;

-- Every refresh token rotated out while it would still be valid, not only the
-- last one: any of them presented again means it was copied.
CREATE TABLE session_refresh_used (
  refresh_hash TEXT    PRIMARY KEY,
  session_id   INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  rotated_at   INTEGER NOT NULL,
  expires      INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX idx_session_refresh_used_session ON session_refresh_used(session_id);
INSERT INTO session_refresh_used (refresh_hash, session_id, rotated_at, expires)
  SELECT prev_refresh_hash, id, rotated_at, refresh_expires FROM sessions WHERE prev_refresh_hash IS NOT NULL;
