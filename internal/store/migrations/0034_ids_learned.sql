-- 0034: Mayak's own address as the routers see it, learned from its own
-- logins (SPEC M9.4, REVIEW R5): kept over restarts, so the attack watch
-- never counts — and auto mode never blocks — that address right after one.
CREATE TABLE ids_learned (
  ip TEXT PRIMARY KEY,
  at INTEGER NOT NULL -- epoch ms, the last login seen from it
);
