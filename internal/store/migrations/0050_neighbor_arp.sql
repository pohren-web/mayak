-- 0050: a neighbour that reported no address gets the one the router's ARP
-- table gives for its MAC (SPEC M12, M16.9); marked, so the UI can say so.
ALTER TABLE device_neighbors ADD COLUMN address_from_arp INTEGER NOT NULL DEFAULT 0;
