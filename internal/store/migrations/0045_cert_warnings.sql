-- 0045: certificates already told to the webhooks (SPEC M16.7), so each is
-- told once a stage: 'soon' (within the days set) and 'expired'. Keyed by the
-- end too: a renewed certificate is told again when its new end comes near.
CREATE TABLE cert_warnings (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name      TEXT NOT NULL,
  expires   INTEGER NOT NULL,  -- epoch ms, the end it was told for
  stage     TEXT NOT NULL,     -- 'soon' | 'expired'
  at        INTEGER NOT NULL,  -- epoch ms, when it was told
  PRIMARY KEY (device_id, name, expires, stage)
);
