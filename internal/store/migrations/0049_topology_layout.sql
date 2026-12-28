-- 0049: the topology map's layout (SPEC M12): where each node was put by
-- hand, per view, shared by everyone who opens that view. A view is a site
-- ('site:<id>'), the devices without a site ('none') or all ('all'). A node
-- is a device ('d:<id>') or a neighbour that is not a device here ('n:<key>').
CREATE TABLE topology_layout (
  view TEXT NOT NULL,
  node TEXT NOT NULL,
  x    REAL NOT NULL,
  y    REAL NOT NULL,
  PRIMARY KEY (view, node)
);
