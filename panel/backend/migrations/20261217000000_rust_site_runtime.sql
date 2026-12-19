-- Support for bare-metal Rust app runtime with managed systemd process + nginx reverse proxy
ALTER TABLE sites DROP CONSTRAINT IF EXISTS chk_sites_runtime;
ALTER TABLE sites ADD CONSTRAINT chk_sites_runtime CHECK (runtime IN ('static', 'php', 'proxy', 'node', 'python', 'rust'));
