-- 0088: the network map remembers cables (queue 107, 108). A row is one run
-- of a cable between two devices of Mayak, a_id < b_id: from_ts, to_ts (the
-- last time it was seen working), epoch ms. ended: '' it works; 'down' an end
-- stopped answering or lost its link; 'speed' it goes on at another speed (the
-- next row); 'gone' both ends work and no longer say they are linked;
-- 'forgotten' an admin said it was taken away on purpose.
CREATE TABLE map_cables (
  id       INTEGER PRIMARY KEY,
  a_id     INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  b_id     INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  a_port   TEXT NOT NULL DEFAULT '', -- '' that end does not say it
  b_port   TEXT NOT NULL DEFAULT '',
  speed    TEXT NOT NULL DEFAULT '',
  wireless INTEGER NOT NULL DEFAULT 0,
  standby  INTEGER NOT NULL DEFAULT 0,
  from_ts  INTEGER NOT NULL,
  to_ts    INTEGER NOT NULL,
  ended    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX map_cables_pair ON map_cables (a_id, b_id, to_ts);
CREATE INDEX map_cables_to ON map_cables (to_ts);

-- When Mayak was looking: the runs of its rounds. Between two of them nobody
-- knows what the network did.
CREATE TABLE map_watch (
  from_ts INTEGER PRIMARY KEY,
  to_ts   INTEGER NOT NULL
);
