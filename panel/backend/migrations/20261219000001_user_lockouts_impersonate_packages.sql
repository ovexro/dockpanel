-- WHM-style user management: per-(account, IP) login lockouts, admin impersonation,
-- reusable hosting packages, per-user resource quotas, and last-login tracking.

CREATE TABLE IF NOT EXISTS hosting_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    max_sites INT,
    max_databases INT,
    max_mailboxes INT,
    max_disk_mb BIGINT,
    default_cpu_percent INT,
    default_memory_mb INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_login_ip TEXT,
    ADD COLUMN IF NOT EXISTS package_id UUID REFERENCES hosting_packages(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS quota_max_sites INT,
    ADD COLUMN IF NOT EXISTS quota_max_databases INT,
    ADD COLUMN IF NOT EXISTS quota_max_mailboxes INT,
    ADD COLUMN IF NOT EXISTS quota_max_disk_mb BIGINT,
    ADD COLUMN IF NOT EXISTS quota_default_cpu_percent INT,
    ADD COLUMN IF NOT EXISTS quota_default_memory_mb INT,
    ADD COLUMN IF NOT EXISTS invite_token TEXT,
    ADD COLUMN IF NOT EXISTS invite_expires TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS login_lockouts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    attempt_count INT NOT NULL DEFAULT 1,
    first_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_until TIMESTAMPTZ,
    last_user_agent TEXT,
    UNIQUE(email, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_login_lockouts_user ON login_lockouts(user_id);
CREATE INDEX IF NOT EXISTS idx_login_lockouts_email ON login_lockouts(LOWER(email));
CREATE INDEX IF NOT EXISTS idx_login_lockouts_locked_until ON login_lockouts(locked_until);

CREATE TABLE IF NOT EXISTS impersonation_sessions (
    jti TEXT PRIMARY KEY,
    admin_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    admin_jti TEXT,
    target_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_impersonation_sessions_expires ON impersonation_sessions(expires_at);
