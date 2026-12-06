-- alert_runbooks was one global table: any admin could overwrite the runbook
-- text that rides in EVERY admin's alert emails/Slack/webhooks. Now a row
-- belongs to one admin (user_id); rows that already exist keep user_id NULL and
-- become the shared default every admin falls back to (read-only via the API).
-- Resolution: own row -> shared (NULL) row -> compiled-in default.
ALTER TABLE alert_runbooks DROP CONSTRAINT alert_runbooks_pkey;
ALTER TABLE alert_runbooks ADD COLUMN user_id UUID REFERENCES users(id) ON DELETE CASCADE;
CREATE UNIQUE INDEX alert_runbooks_user_type_uniq ON alert_runbooks (user_id, alert_type) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX alert_runbooks_shared_type_uniq ON alert_runbooks (alert_type) WHERE user_id IS NULL;
