-- Per-site analytics, collected by services::analytics_collector from the logs
-- on each site's own server.

-- When collection was switched on for the site; NULL, the default, is off: its logs
-- are not read, and the tables below hold nothing for it.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS analytics_enabled_at TIMESTAMPTZ;
-- Whether the site's vhost serves the opt-in snippet.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS analytics_script_enabled BOOLEAN NOT NULL DEFAULT FALSE;

-- One row per page view, kept 90 days. `source` is 'log' (nginx access log) or
-- 'script' (the snippet); the two describe the same visits and are never summed.
-- `visitor` is a hash under a salt that is deleted within two days, so it cannot
-- be traced back to an address or joined across days.
CREATE TABLE IF NOT EXISTS site_pageviews (
    site_id  UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source   TEXT NOT NULL CHECK (source IN ('log', 'script')),
    ts       TIMESTAMPTZ NOT NULL,
    visitor  UUID NOT NULL,
    path     TEXT NOT NULL,
    -- NULL: a navigation inside the site. '': no referrer.
    referrer TEXT,
    browser  TEXT NOT NULL,
    os       TEXT NOT NULL,
    device   TEXT NOT NULL,
    -- NULL: unknown.
    country  TEXT
);
CREATE INDEX IF NOT EXISTS idx_site_pageviews_site ON site_pageviews (site_id, source, ts);
-- For the retention sweep. Rows arrive in time order, so BRIN stays tiny.
CREATE INDEX IF NOT EXISTS idx_site_pageviews_ts ON site_pageviews USING brin (ts);

-- site_pageviews summed per finished UTC day and dimension ('total' has value ''). Exact
-- when added up over days, because a visitor's hash never spans two of them.
-- Written once a day is over (site_analytics_offsets.rollup_from); kept as long as
-- the rows are.
CREATE TABLE IF NOT EXISTS site_pageviews_daily (
    site_id   UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source    TEXT NOT NULL,
    day       DATE NOT NULL,
    dimension TEXT NOT NULL,
    value     TEXT NOT NULL,
    visitors  BIGINT NOT NULL,
    views     BIGINT NOT NULL,
    PRIMARY KEY (site_id, source, dimension, day, value)
);

-- Every request in the access log, bots and assets included, kept 13 months.
CREATE TABLE IF NOT EXISTS site_requests_hourly (
    site_id  UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    hour     TIMESTAMPTZ NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    bytes    BIGINT NOT NULL DEFAULT 0,
    s2xx     BIGINT NOT NULL DEFAULT 0,
    s3xx     BIGINT NOT NULL DEFAULT 0,
    s4xx     BIGINT NOT NULL DEFAULT 0,
    s5xx     BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour)
);

-- Read checkpoints. Separate from site_traffic_offsets on purpose: bandwidth
-- quotas must not depend on whether analytics ran.
CREATE TABLE IF NOT EXISTS site_analytics_offsets (
    site_id      UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source       TEXT NOT NULL CHECK (source IN ('log', 'script')),
    log_inode    BIGINT,
    log_offset   BIGINT,
    read_until   BIGINT,
    -- When collection first succeeded: a period before this cannot be compared against.
    since        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    collected_at TIMESTAMPTZ,
    -- 'agent_outdated' or 'unavailable'; NULL after a successful collection.
    problem      TEXT,
    -- First day not yet in site_pageviews_daily, or not with all its rows. From
    -- here on, readers count site_pageviews. NULL before the first page view.
    rollup_from  DATE,
    PRIMARY KEY (site_id, source)
);

CREATE TABLE IF NOT EXISTS analytics_salts (
    day  DATE PRIMARY KEY,
    salt TEXT NOT NULL
);
