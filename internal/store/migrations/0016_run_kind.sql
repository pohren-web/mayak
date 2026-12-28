-- 0016: upgrade runs (SPEC M6.7) share the run history with command runs;
-- kind tells them apart.
ALTER TABLE command_runs ADD COLUMN kind TEXT NOT NULL DEFAULT 'commands';
