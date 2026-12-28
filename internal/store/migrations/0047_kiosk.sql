-- 0047: kiosk accounts (SPEC M16.10): a viewer account for a screen on the
-- wall. Its sessions last sessions.kiosk_days instead of sessions.days and
-- are bound to the address they signed in from (sessions.kiosk = 1).
ALTER TABLE users ADD COLUMN kiosk INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN kiosk INTEGER NOT NULL DEFAULT 0;
