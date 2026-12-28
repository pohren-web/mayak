-- 0060: routing as last read (SPEC M4.11, M4.9): JSON with the route counts
-- of IPv4 and IPv6 per protocol, the IPv6 neighbours and the OSPF
-- neighbours; NULL = never read.
ALTER TABLE devices ADD COLUMN routing TEXT;
