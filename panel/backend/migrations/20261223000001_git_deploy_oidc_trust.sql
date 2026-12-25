-- GitHub Actions can deploy a git deployment with a short-lived OIDC token
-- instead of a stored secret. One trust policy per deployment says which
-- repository (and which ref, and optionally which environment) may do so.
CREATE TABLE IF NOT EXISTS git_deploy_oidc_trusts (
    git_deploy_id UUID PRIMARY KEY REFERENCES git_deploys(id) ON DELETE CASCADE,
    -- "owner/repo", compared case-insensitively with the token's `repository` claim.
    repository TEXT NOT NULL,
    -- GitHub's numeric id for that repository, pinned by the first token that
    -- passes the policy. A repository deleted and re-created under the same name
    -- gets a new id, so it cannot inherit the trust.
    repository_id TEXT,
    -- A full ref ("refs/heads/main") or a prefix ending in "*" ("refs/tags/v*").
    -- NULL means the deployment's own branch.
    ref_pattern TEXT,
    -- When set, the token's `environment` claim must equal it.
    environment TEXT,
    -- The `aud` the token must carry.
    audience TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Tokens that have started a deploy, by `jti`, so that each starts only one even
-- across a panel restart. Not tied to a deployment: deleting one must not make its
-- tokens usable again on another that trusts the same repository.
CREATE TABLE IF NOT EXISTS git_deploy_oidc_spent_tokens (
    jti TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_git_deploy_oidc_spent_tokens_expires_at
    ON git_deploy_oidc_spent_tokens (expires_at);
