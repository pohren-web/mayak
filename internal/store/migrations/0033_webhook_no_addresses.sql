-- 0033: a webhook may leave addresses out of what it sends (SPEC M16.11).
ALTER TABLE webhooks ADD COLUMN no_addresses INTEGER NOT NULL DEFAULT 0;
