-- Explicit ownership for mail_domains so tenants can own standalone mail domains
-- and admins can transfer mail domains between accounts.

ALTER TABLE mail_domains
    ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_mail_domains_user_id ON mail_domains (user_id);

-- Backfill explicit ownership from unambiguous matching sites on the same server.
-- Rows with no matching site (or ambiguous multi-owner sites) stay NULL (admin-managed).
UPDATE mail_domains md
SET user_id = matched.user_id
FROM (
    SELECT s.server_id, lower(s.domain) AS domain, MIN(s.user_id::text)::uuid AS user_id
    FROM sites s
    WHERE s.server_id IS NOT NULL
    GROUP BY s.server_id, lower(s.domain)
    HAVING COUNT(DISTINCT s.user_id) = 1
) matched
WHERE md.user_id IS NULL
  AND md.server_id = matched.server_id
  AND lower(md.domain) = matched.domain;
