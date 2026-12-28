-- 0029: blocking login attackers (SPEC M9.4 auto mode, ADR-0008). A router
-- opts in by hand; an offender's block result is kept per router.
ALTER TABLE devices ADD COLUMN ids_block INTEGER NOT NULL DEFAULT 0;

CREATE TABLE ids_blocks (
  ip        TEXT NOT NULL,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  action    TEXT NOT NULL,     -- block or release
  error     TEXT NOT NULL,     -- '' = done
  at        INTEGER NOT NULL,  -- epoch ms
  PRIMARY KEY (ip, device_id)
);
