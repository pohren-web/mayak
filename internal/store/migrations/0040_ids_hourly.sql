-- Attack review A14: the new offenders of each clock hour - listed, and
-- confirmed (what auto mode writes a block for). Audit mode measures with it
-- what the safety stop of new blocks an hour will be up against.
CREATE TABLE ids_hourly (
  hour      INTEGER PRIMARY KEY, -- epoch hours (ms / 3600000)
  listed    INTEGER NOT NULL DEFAULT 0,
  confirmed INTEGER NOT NULL DEFAULT 0
);
