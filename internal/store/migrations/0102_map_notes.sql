-- What people write on the network map (SPEC M12, queue 208): captions and
-- frames, for everyone, of one way to draw a view (as topology_layout).
CREATE TABLE map_notes (
  view TEXT    NOT NULL,
  n    INTEGER NOT NULL,
  kind TEXT    NOT NULL,            -- text | frame
  text TEXT    NOT NULL DEFAULT '',
  x    REAL    NOT NULL,
  y    REAL    NOT NULL,
  w    REAL    NOT NULL DEFAULT 0,  -- of a frame
  h    REAL    NOT NULL DEFAULT 0,
  PRIMARY KEY (view, n)
) WITHOUT ROWID;
