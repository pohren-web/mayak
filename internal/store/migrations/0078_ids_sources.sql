-- 0078: whose word counts for a block, and Mayak's own address as each
-- router sees it (queue 85, independent check of automatic blocking, V4, V5).

-- the last login of Mayak itself found in the router's own log, and where the
-- router saw it come from: a router that does not show it cannot say who is
-- an attacker - it could be Mayak's own address
ALTER TABLE ids_heard ADD COLUMN own_at INTEGER; -- epoch ms
ALTER TABLE ids_heard ADD COLUMN own_ip TEXT;

-- what this router reports may lead to a block on the whole fleet. Set for
-- the devices an admin of all sites adds while signed in; for others such an
-- admin says so (Security page). Today's devices count, unless somebody else
-- could have added them.
ALTER TABLE devices ADD COLUMN ids_source INTEGER NOT NULL DEFAULT 0;
UPDATE devices SET ids_source = 1
  WHERE NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND scope_mode = 'sites')
    AND NOT EXISTS (SELECT 1 FROM api_keys WHERE role IN ('admin', 'superadmin'));
