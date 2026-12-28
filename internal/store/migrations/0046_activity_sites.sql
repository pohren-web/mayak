-- 0046: the sites an activity-log entry is about (SPEC M1.4), so an admin of
-- some sites sees the entries of those sites only. site_id 0: a device
-- without a site. An entry without rows here is about the whole installation
-- (users, settings, the IDS whitelist ...): admins of every site only — and
-- its author. Entries written before this have none.
CREATE TABLE activity_sites (
  activity_id INTEGER NOT NULL REFERENCES activity(id) ON DELETE CASCADE,
  site_id     INTEGER NOT NULL,
  PRIMARY KEY (activity_id, site_id)
);
CREATE INDEX idx_activity_sites_site ON activity_sites(site_id);
