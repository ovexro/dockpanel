-- Track 5: Per-account SSH keys, opt-in jailed SSH shell on SFTP sites,
-- and per-site/worker CPU & memory history visible to account owners.

CREATE TABLE IF NOT EXISTS user_ssh_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    key_type TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_user_ssh_keys_user_id ON user_ssh_keys (user_id);

ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS ssh_shell_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS site_resource_metrics (
    id BIGSERIAL PRIMARY KEY,
    site_id UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    unit_name TEXT NOT NULL,
    unit_kind TEXT NOT NULL DEFAULT 'app',
    cpu_pct REAL NOT NULL DEFAULT 0,
    mem_bytes BIGINT NOT NULL DEFAULT 0,
    tasks INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_site_resource_metrics_site_time
    ON site_resource_metrics (site_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_site_resource_metrics_created_at
    ON site_resource_metrics (created_at);
