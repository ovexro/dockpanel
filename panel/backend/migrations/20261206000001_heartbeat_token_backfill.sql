-- Heartbeat monitors created, imported or switched to the heartbeat type after the first
-- backfill (20260323000000) were stored without a ping secret, so their ping URL could
-- never authenticate. Give each of them one; the app now sets it on every write path.
UPDATE monitors
SET heartbeat_token = replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')
WHERE monitor_type = 'heartbeat' AND heartbeat_token IS NULL;
