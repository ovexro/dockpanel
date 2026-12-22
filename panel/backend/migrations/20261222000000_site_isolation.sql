-- GH #246: what the agent last said about a site being shut to the other accounts
-- on its server. False until the panel has asked, so every site made before
-- per-site accounts starts as not isolated.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS isolated BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS isolation_note TEXT;
