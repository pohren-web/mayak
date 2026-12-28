-- How the last successful poll read the device (SPEC M3.6): ssh, rest or snmp.
-- With "SNMP first" a device managed over SSH or REST is read over SNMP
-- between its full polls.
ALTER TABLE devices ADD COLUMN poll_via TEXT;
