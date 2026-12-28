-- 0070: the language of what a webhook sends (queue 52): en, ru or uk. Names
-- of events and fields stay English in every language.
ALTER TABLE webhooks ADD COLUMN lang TEXT NOT NULL DEFAULT 'en';
