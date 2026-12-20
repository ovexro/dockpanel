-- Track 3: Full Account Backups (cPanel-style account archive + selective restore)

CREATE TABLE IF NOT EXISTS account_backups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    server_id UUID REFERENCES servers(id) ON DELETE SET NULL,
    account_slug TEXT NOT NULL,
    filename TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256_hash TEXT,
    sites_count INT NOT NULL DEFAULT 0,
    databases_count INT NOT NULL DEFAULT 0,
    mail_domains_count INT NOT NULL DEFAULT 0,
    dns_zones_count INT NOT NULL DEFAULT 0,
    crons_count INT NOT NULL DEFAULT 0,
    manifest JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'completed',
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_account_backups_user_created
    ON account_backups(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_account_backups_server
    ON account_backups(server_id);
