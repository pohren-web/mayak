-- 0096: what an admin has written down for the day a router has to be put back
-- (SPEC M7.14, queue 158): which passwords and keys, by their place in the
-- configuration, who said so and when. Never the passwords themselves.
CREATE TABLE restore_notes (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  items     TEXT    NOT NULL,          -- JSON ["/ppp secret|anna|password", ...]
  by_user   TEXT    NOT NULL,
  at        INTEGER NOT NULL           -- epoch ms
);
