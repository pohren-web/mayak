-- 0076: Mayak's own addresses are kept only when the router's own log shows
-- the login (queue 80, finding I2 of the independent audit of 2026-12-22). The
-- ones stored before were taken from syslog messages alone, which a computer
-- behind a router's NAT can send, and an own address is never blocked: they
-- are learned again from the next logins.
DELETE FROM ids_learned;
