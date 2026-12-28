-- 0044: a paused site (SPEC M16.2). Its devices were paused with it; a device
-- added to it or moved into it while it is paused is paused too, until the
-- same time. NULL = not paused, 0 = until resumed by hand, else the time
-- (epoch ms) it ends by itself.
ALTER TABLE sites ADD COLUMN paused_until INTEGER;
