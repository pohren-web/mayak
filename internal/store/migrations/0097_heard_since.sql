-- 0097: since when a router's log has been coming the trusted way without a
-- gap of a week (queue 160): the measurement before automatic blocking says
-- which routers it covers, and for how long. Of the routers of today only the
-- last message is known: they count from that one, never from too early.
ALTER TABLE ids_heard ADD COLUMN trusted_since INTEGER; -- epoch ms
UPDATE ids_heard SET trusted_since = trusted_at;
