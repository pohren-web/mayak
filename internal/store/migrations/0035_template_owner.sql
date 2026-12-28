-- 0035: who may change a template (REVIEW R15): its owner, or an admin — and
-- either only while they see every site it was made for. owner_id: who made
-- it (NULL: before 0035, an API key, or the account is gone). sites: the
-- sites its maker saw then, as a comma list of site ids ('' = none); NULL =
-- every site (made by someone who sees them all, or before 0035: then only
-- an admin of every site changes it).
ALTER TABLE templates ADD COLUMN owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE templates ADD COLUMN sites TEXT;
