-- 0085: when a thing was last seen on the port it is shown at, not only by a
-- switch further up (epoch ms; NULL: as last_seen).
ALTER TABLE map_hosts ADD COLUMN place_at INTEGER;
