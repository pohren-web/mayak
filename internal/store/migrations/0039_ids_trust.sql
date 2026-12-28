-- 0039: the trust model of the login-attack watch (ADR-0008 "Trust", attack
-- review 2026-11-12: A3, A4, A5).
-- confirmed: the threshold was reached in trusted messages (syslog over TCP
-- from the router's management address). An offender listed from messages
-- whose sender can be forged stays 0: shown, never blocked for that alone.
ALTER TABLE ids_offenders ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0;
UPDATE ids_offenders SET confirmed = 1 WHERE state = 'blocked';
-- Mayak's own addresses were learned from untrusted messages too (A5): what
-- is stored may be an attacker's. Learned again from the next trusted login.
DELETE FROM ids_learned;
