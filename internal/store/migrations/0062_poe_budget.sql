-- A device's own PoE budget in watts (SPEC M4.2): its power supply's, when
-- it differs from the model's; NULL = the model's figure.
ALTER TABLE devices ADD COLUMN poe_budget_w REAL;
