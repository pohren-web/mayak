-- 0026: the vendor patch gap (SPEC M9.2). MikroTik edits a published
-- changelog now and then (a CVE id added weeks later): the notes of the
-- versions in the branches in use are fetched again with every version
-- check; the text first seen is kept, a changed one replaces it and is
-- marked with when it changed.
ALTER TABLE routeros_notes ADD COLUMN first_text TEXT;     -- NULL: never changed
ALTER TABLE routeros_notes ADD COLUMN edited_at  INTEGER;  -- epoch ms of the last change seen
ALTER TABLE routeros_notes ADD COLUMN checked_at INTEGER;  -- epoch ms of the last fetch
