-- 0004: SNMP port per device (SNMP behind a port forward; REVIEW BUG-7).
ALTER TABLE devices ADD COLUMN snmp_port INTEGER NOT NULL DEFAULT 161;
