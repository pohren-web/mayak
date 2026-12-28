-- 0036: a syslog line attributed to a device by the host name in the
-- message alone, not by the sender's address (REVIEW R17): 1 — anybody who
-- reaches the syslog port can write a router's name, so the Logs page marks
-- it; 0 — by the sender's address; NULL — no device, or stored before 0036.
ALTER TABLE logs ADD COLUMN by_name INTEGER;
