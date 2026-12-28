-- 0087: what of the network map is drawn (queue 103), for everyone who opens
-- the view: the device the tree starts from ('' = the one Mayak chooses), the
-- parts left out and the parts folded into the box they hang on (JSON lists of
-- node keys, as in topology_layout). A view is as in topology_layout, the same
-- for both directions of the tree.
CREATE TABLE topology_shown (
  view   TEXT PRIMARY KEY,
  root   TEXT NOT NULL,
  hidden TEXT NOT NULL,
  folded TEXT NOT NULL
);
