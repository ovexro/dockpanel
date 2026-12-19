-- Per-(account, IP) login lockouts and last-login tracking.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_login_ip TEXT;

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
