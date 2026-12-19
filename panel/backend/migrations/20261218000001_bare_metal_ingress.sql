-- Phase 4 bare-metal ingress & app runtime enhancements:
-- 1. Configurable X-Frame-Options per site ('SAMEORIGIN', 'DENY', or 'off' to defer to upstream).
-- 2. Configurable MemoryMax / CPUQuota on managed app services (node/python/rust).
-- 3. Optional site-local Unix socket path on managed site workers (e.g. PeerJS signalling).
-- 4. Structured same-origin sub-path reverse-proxy routes (site-local Unix sockets or loopback TCP).

ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS x_frame_options TEXT NOT NULL DEFAULT 'SAMEORIGIN'
        CHECK (x_frame_options IN ('SAMEORIGIN', 'DENY', 'off')),
    ADD COLUMN IF NOT EXISTS app_memory_mb INT NOT NULL DEFAULT 512
        CHECK (app_memory_mb >= 64 AND app_memory_mb <= 16384),
    ADD COLUMN IF NOT EXISTS app_cpu_quota INT NOT NULL DEFAULT 100
        CHECK (app_cpu_quota >= 10 AND app_cpu_quota <= 800);

ALTER TABLE site_workers
    ADD COLUMN IF NOT EXISTS socket_path TEXT;

CREATE TABLE IF NOT EXISTS site_proxy_routes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    path_prefix TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('unix', 'tcp')),
    target_socket TEXT,
    target_port INT CHECK (target_port IS NULL OR (target_port >= 1024 AND target_port <= 65535)),
    websocket BOOLEAN NOT NULL DEFAULT true,
    proxy_buffering BOOLEAN NOT NULL DEFAULT false,
    no_logs BOOLEAN NOT NULL DEFAULT false,
    no_store BOOLEAN NOT NULL DEFAULT false,
    max_body_kb INT NOT NULL DEFAULT 1024 CHECK (max_body_kb >= 1 AND max_body_kb <= 1048576),
    read_timeout_secs INT NOT NULL DEFAULT 75 CHECK (read_timeout_secs >= 5 AND read_timeout_secs <= 86400),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (site_id, path_prefix)
);

CREATE INDEX IF NOT EXISTS idx_site_proxy_routes_site_id ON site_proxy_routes (site_id);
