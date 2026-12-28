-- 0095: the routers Mayak may write to (queue 138, ADR-0005). None is marked
-- by default: an admin marks them one by one, a site, or all of them.
ALTER TABLE devices ADD COLUMN write_allowed INTEGER NOT NULL DEFAULT 0;

-- An installation that could write to every router until now must not change
-- without a word. Whether it could is not in the database (READ_ONLY), so the
-- next start of the server decides (fleet.DecideWrites) and removes this row.
INSERT INTO settings (key, value) SELECT 'writes.decide', '1' WHERE EXISTS (SELECT 1 FROM devices);
