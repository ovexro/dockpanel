-- Root is chosen per cron job and per deploy script. Existing rows start unticked:
-- they run as the site's own user until an administrator ticks them.
ALTER TABLE crons ADD COLUMN IF NOT EXISTS run_as_root BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE deploy_configs ADD COLUMN IF NOT EXISTS script_as_root BOOLEAN NOT NULL DEFAULT FALSE;
