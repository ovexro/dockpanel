-- Track the DockPanel-managed native local MySQL registration per server by ID
-- so lookup, reconnect, and uninstall cleanup never collide with or overwrite
-- manually registered loopback MySQL instances (e.g. another port or TLS mode).
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS local_mysql_server_id UUID
        REFERENCES external_db_servers(id) ON DELETE SET NULL;
