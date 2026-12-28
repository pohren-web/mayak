-- 0094: a run of commands under an undo timer (queue 126, ADR-0013): what takes
-- the commands back, encrypted like the command itself ('' = no timer), and how
-- many seconds the router waits for the confirmation.
ALTER TABLE command_runs ADD COLUMN undo TEXT NOT NULL DEFAULT '';
ALTER TABLE command_runs ADD COLUMN undo_after INTEGER NOT NULL DEFAULT 0;
