-- 0083: as 0082: computers that say "bridge" as well were still taken for
-- equipment in 0.7.57. The next read fills it again.
UPDATE map_hosts SET class = NULL;
