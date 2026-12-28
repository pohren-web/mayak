-- 0038: command_results.device_id is set to NULL when a device is deleted
-- (ON DELETE SET NULL); without an index every device delete scanned the
-- whole run history under the write lock (REVIEW S4).
CREATE INDEX command_results_device ON command_results(device_id);
