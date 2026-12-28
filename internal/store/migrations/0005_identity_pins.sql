-- 0005: REST certificate pinned on first use (REVIEW SEC-5), the identity a
-- device presented when it was refused as 'key-changed' or 'other-device'
-- (BUG-4) so an admin can accept exactly that, and the 'disabled' status.
ALTER TABLE devices ADD COLUMN tls_fingerprint TEXT;
ALTER TABLE devices ADD COLUMN pending_identity TEXT; -- JSON; NULL = nothing to accept
UPDATE devices SET status = 'disabled' WHERE enabled = 0;
