-- Per-site managed background workers (hardened systemd services sharing the site's user, working dir, and .env)
CREATE TABLE IF NOT EXISTS site_workers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name VARCHAR(48) NOT NULL,
    command TEXT NOT NULL,
    runtime VARCHAR(16) NOT NULL DEFAULT 'site' CHECK (runtime IN ('site', 'rust', 'node', 'python', 'php')),
    numprocs INT NOT NULL DEFAULT 1 CHECK (numprocs >= 1 AND numprocs <= 8),
    memory_mb INT NOT NULL DEFAULT 512 CHECK (memory_mb >= 64 AND memory_mb <= 4096),
    cpu_quota INT NOT NULL DEFAULT 100 CHECK (cpu_quota >= 10 AND cpu_quota <= 400),
    stop_grace_secs INT NOT NULL DEFAULT 30 CHECK (stop_grace_secs >= 5 AND stop_grace_secs <= 300),
    restart_on_deploy BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (site_id, name)
);

CREATE INDEX IF NOT EXISTS idx_site_workers_site_id ON site_workers(site_id);
