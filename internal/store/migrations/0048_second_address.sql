-- 0048: second address of a device (SPEC M17.8): a second provider's address
-- of the same router, polled while the first does not answer, and only once
-- the router there shows the pinned identity.
ALTER TABLE devices ADD COLUMN host2 TEXT;             -- NULL: none
ALTER TABLE devices ADD COLUMN host2_active INTEGER NOT NULL DEFAULT 0; -- polled at host2 now
ALTER TABLE devices ADD COLUMN host2_since TEXT;       -- UTC: when the last switch was made
ALTER TABLE devices ADD COLUMN host2_ok INTEGER;       -- last check of host2: 1 answered, 0 not, NULL not checked yet
ALTER TABLE devices ADD COLUMN host2_checked_at TEXT;  -- UTC
ALTER TABLE devices ADD COLUMN host2_error TEXT;       -- why it did not answer
