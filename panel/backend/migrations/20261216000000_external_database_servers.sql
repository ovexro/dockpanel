-- External database servers as database sources (GH #225).
--
-- An admin registers a PostgreSQL / MySQL / MariaDB server DockPanel did not
-- create (a separate DB host, a managed service), then provisions a database on
-- it or links an existing one for a site or stack. `server_id` pins the server
-- to the one DockPanel host that may use it; NULL means any host may.
CREATE TABLE IF NOT EXISTS external_db_servers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- The admin who registered it, for the record only: servers are shared by
    -- every admin. SET NULL, not CASCADE: deleting that admin must not take the
    -- server away from other users' databases (whose FK below is NO ACTION, so a
    -- cascade would make the user delete fail).
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    server_id UUID REFERENCES servers(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    engine VARCHAR(20) NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb')),
    host VARCHAR(255) NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    tls_mode VARCHAR(20) NOT NULL DEFAULT 'prefer'
        CHECK (tls_mode IN ('disable', 'prefer', 'require', 'verify-full')),
    -- Optional: a link-only server needs no admin login.
    admin_user VARCHAR(128),
    admin_password_enc TEXT,
    -- PostgreSQL: the database to connect to for CREATE DATABASE.
    maintenance_db VARCHAR(63) NOT NULL DEFAULT 'postgres',
    -- MySQL/MariaDB: the host part of 'user'@'host' for provisioned users.
    user_host VARCHAR(255) NOT NULL DEFAULT '%',
    server_version TEXT,
    can_provision BOOLEAN,
    last_checked_at TIMESTAMPTZ,
    last_check_ok BOOLEAN,
    last_check_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_eds_admin_pair CHECK ((admin_user IS NULL) = (admin_password_enc IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_eds_name ON external_db_servers(name);
CREATE INDEX IF NOT EXISTS idx_eds_server_id ON external_db_servers(server_id);

-- NO ACTION (the default), not RESTRICT: deleting a fleet server cascades its
-- sites (so their databases) AND its pinned external servers in one statement,
-- and NO ACTION is checked at the end of that statement. The route refuses to
-- delete an external server that is still referenced.
ALTER TABLE databases ADD COLUMN IF NOT EXISTS external_server_id UUID
    REFERENCES external_db_servers(id) ON DELETE NO ACTION;
ALTER TABLE databases ADD COLUMN IF NOT EXISTS external_mode VARCHAR(20)
    CHECK (external_mode IN ('provisioned', 'linked'));

ALTER TABLE databases DROP CONSTRAINT IF EXISTS chk_databases_external_pair;
ALTER TABLE databases ADD CONSTRAINT chk_databases_external_pair
    CHECK ((external_server_id IS NULL) = (external_mode IS NULL));

-- An external database has no container and takes no port: the port index is
-- global, and remote servers usually share 5432/3306.
ALTER TABLE databases DROP CONSTRAINT IF EXISTS chk_databases_external_no_container;
ALTER TABLE databases ADD CONSTRAINT chk_databases_external_no_container
    CHECK (external_server_id IS NULL OR (container_id IS NULL AND port IS NULL));

-- Two provisioned databases cannot claim the same name on one server.
CREATE UNIQUE INDEX IF NOT EXISTS idx_databases_external_provisioned_name
    ON databases(external_server_id, name) WHERE external_mode = 'provisioned';
CREATE INDEX IF NOT EXISTS idx_databases_external_server ON databases(external_server_id);
