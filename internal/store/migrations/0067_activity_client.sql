-- The address and the browser of each activity entry (SPEC M14, queue 29):
-- where a change or a sign-in came from. NULL: the CLI, the server itself,
-- or an entry written before 0.7.34.
ALTER TABLE activity ADD COLUMN ip TEXT;
ALTER TABLE activity ADD COLUMN user_agent TEXT;
