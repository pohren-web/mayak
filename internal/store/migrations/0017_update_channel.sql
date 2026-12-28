-- 0017: the update channel set on each router (SPEC M6.9) — what it installs
-- from, which may differ from the channel of the build it runs — and the one
-- before the last change made here (undo).
ALTER TABLE devices ADD COLUMN update_channel TEXT;
ALTER TABLE devices ADD COLUMN previous_channel TEXT;
