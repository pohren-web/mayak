-- 0015: RouterOS releases (SPEC M6.6): the latest version of each channel
-- from MikroTik's upgrade server, cached release notes, and the RouterBOARD
-- firmware of every device (current and the one the installed RouterOS brings).
ALTER TABLE devices ADD COLUMN firmware_current TEXT;
ALTER TABLE devices ADD COLUMN firmware_upgrade TEXT;

CREATE TABLE routeros_releases (
  channel    TEXT    PRIMARY KEY,
  version    TEXT    NOT NULL,
  released   INTEGER NOT NULL,   -- epoch ms
  checked_at INTEGER NOT NULL
) WITHOUT ROWID;

-- release notes never change once published: fetched once, kept
CREATE TABLE routeros_notes (
  version    TEXT    PRIMARY KEY,
  text       TEXT    NOT NULL,
  fetched_at INTEGER NOT NULL
) WITHOUT ROWID;
