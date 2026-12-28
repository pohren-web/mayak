-- The MikroTik power supply a device runs on (SPEC M4.2, queue 22): its
-- name from the catalog in internal/fleet/poe_budget.go; the PoE budget is
-- then the supply's watts less the model's own use. NULL = none chosen.
ALTER TABLE devices ADD COLUMN poe_psu TEXT;
