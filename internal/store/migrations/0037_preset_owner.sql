-- 0037: who sees and changes a preset (REVIEW R21): a filter may name sites,
-- so a preset is seen only by users who see every site it was made for, and
-- changed by its owner or an admin of those sites. Columns as in 0035:
-- owner_id (NULL: before 0037, an API key, or the account is gone); sites
-- as a comma list of site ids ('' = none), NULL = every site (then only users
-- who see every site see it).
ALTER TABLE presets ADD COLUMN owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE presets ADD COLUMN sites TEXT;
