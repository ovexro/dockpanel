//! How to reach a `databases` row: its own container, or an external server
//! (GH #225).
//!
//! Every path that hands a database to the agent resolves it here, so "is this
//! a container or a remote server" is decided once. A container row keeps the
//! exact request shapes it always had; an external row goes to the agent's
//! `/external-db/*` routes, which a pre-upgrade agent does not have — it answers
//! 404 instead of `docker exec`-ing into a same-named container.

use uuid::Uuid;

/// Columns for [`DbRow`]. Needs [`DB_TARGET_JOINS`] in scope.
pub const DB_TARGET_COLUMNS: &str = "d.id, d.name, d.engine, d.db_user, d.db_password_enc, \
     d.container_id, COALESCE(s.server_id, st.server_id), d.external_server_id, d.external_mode, \
     eds.name, eds.engine, eds.host, eds.port, eds.tls_mode, eds.server_version";

/// The owner joins every database query already makes, plus the external server.
pub const DB_TARGET_JOINS: &str = "LEFT JOIN sites s ON d.site_id = s.id \
     LEFT JOIN docker_stacks st ON d.stack_id = st.id \
     LEFT JOIN external_db_servers eds ON d.external_server_id = eds.id";

pub type DbRow = (
    Uuid,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<String>,
    Option<String>,
);

#[derive(Debug, Clone)]
pub enum DbTarget {
    /// `dockpanel-db-{name}` on the owner's host. `container_id` may be empty
    /// for a row whose container was never confirmed.
    Container { container_id: String },
    External {
        server_id: Uuid,
        server_name: String,
        /// `"provisioned"` or `"linked"`.
        mode: String,
        host: String,
        port: i32,
        tls_mode: String,
        /// The agent's `RemoteTarget` object. No credential.
        remote: serde_json::Value,
    },
}

#[derive(Debug, Clone)]
pub struct DbInfo {
    pub id: Uuid,
    pub name: String,
    pub engine: String,
    pub db_user: String,
    /// Decrypted.
    pub password: String,
    /// The host the owning site/stack lives on — where every operation runs.
    pub owner_server_id: Option<Uuid>,
    pub target: DbTarget,
}

impl DbInfo {
    pub fn from_row(row: DbRow, jwt_secret: &str) -> Self {
        let (
            id,
            name,
            engine,
            db_user,
            password_enc,
            container_id,
            owner_server_id,
            ext_id,
            ext_mode,
            ext_name,
            ext_engine,
            ext_host,
            ext_port,
            ext_tls,
            ext_version,
        ) = row;
        let password = crate::services::secrets_crypto::decrypt_credential_or_legacy(
            &password_enc,
            jwt_secret,
        );
        let target = match (ext_id, ext_host, ext_port) {
            (Some(server_id), Some(host), Some(port)) => {
                let tls_mode = ext_tls.unwrap_or_else(|| "prefer".to_string());
                let remote = crate::routes::external_db_servers::agent_target(
                    ext_engine.as_deref().unwrap_or(&engine),
                    &host,
                    port,
                    &tls_mode,
                    ext_version.as_deref(),
                );
                DbTarget::External {
                    server_id,
                    server_name: ext_name.unwrap_or_default(),
                    mode: ext_mode.unwrap_or_else(|| "linked".to_string()),
                    host,
                    port,
                    tls_mode,
                    remote,
                }
            }
            _ => DbTarget::Container {
                container_id: container_id.unwrap_or_default(),
            },
        };
        DbInfo {
            id,
            name,
            engine,
            db_user,
            password,
            owner_server_id,
            target,
        }
    }

    pub fn is_external(&self) -> bool {
        matches!(self.target, DbTarget::External { .. })
    }

    /// The `remote` object, or `None` for a container row.
    pub fn remote(&self) -> Option<&serde_json::Value> {
        match &self.target {
            DbTarget::External { remote, .. } => Some(remote),
            DbTarget::Container { .. } => None,
        }
    }

    /// `POST /external-db/query` body. External rows only.
    pub fn external_query_body(&self, sql: &str) -> Option<serde_json::Value> {
        self.remote().map(|remote| {
            serde_json::json!({
                "target": remote,
                "user": self.db_user,
                "password": self.password,
                "database": self.name,
                "sql": sql,
            })
        })
    }

    /// `POST /external-db/reset-password` body. External rows only.
    pub fn external_reset_body(&self, new_password: &str) -> Option<serde_json::Value> {
        self.remote().map(|remote| {
            serde_json::json!({
                "target": remote,
                "user": self.db_user,
                "database": self.name,
                "old_password": self.password,
                "new_password": new_password,
            })
        })
    }

    /// The dump request: `(agent path, body)`. A container row keeps the
    /// `/db-backups/dump` shape every caller used to hand-build.
    pub fn dump_call(&self, encryption_key: Option<&str>) -> (&'static str, serde_json::Value) {
        match &self.target {
            DbTarget::External { remote, .. } => (
                "/external-db/dump",
                serde_json::json!({
                    "target": remote,
                    "db_name": self.name,
                    "user": self.db_user,
                    "password": self.password,
                    "encryption_key": encryption_key,
                }),
            ),
            DbTarget::Container { .. } => (
                "/db-backups/dump",
                serde_json::json!({
                    "container_name": format!("dockpanel-db-{}", self.name),
                    "db_name": self.name,
                    "db_type": self.engine,
                    "user": self.db_user,
                    "password": self.password,
                    "encryption_key": encryption_key,
                }),
            ),
        }
    }

    /// The restore request for `filename` in this database's dump directory.
    /// `user` is the login the caller has always restored as (container paths
    /// differ on `name` vs `db_user`, and that choice is kept as it was).
    pub fn restore_call(
        &self,
        filename: &str,
        user: &str,
        encryption_key: Option<&str>,
    ) -> (String, serde_json::Value) {
        match &self.target {
            DbTarget::External { remote, .. } => (
                format!("/external-db/restore/{}/{filename}", self.name),
                serde_json::json!({
                    "target": remote,
                    "user": self.db_user,
                    "password": self.password,
                    "encryption_key": encryption_key,
                }),
            ),
            DbTarget::Container { .. } => (
                format!("/db-backups/{}/restore/{filename}", self.name),
                serde_json::json!({
                    "container_name": format!("dockpanel-db-{}", self.name),
                    "db_type": self.engine,
                    "user": user,
                    "password": self.password,
                    "encryption_key": encryption_key,
                }),
            ),
        }
    }

    /// The `DbSpec` for a site archive.
    ///
    /// An external row carries `remote` and a container name with the
    /// `dockpanel-extdb-` prefix, which nothing ever creates. A pre-upgrade agent
    /// ignores `remote` and tries to `docker exec` that name, which fails — so
    /// the database is reported missing from the archive, never dumped from a
    /// container that happens to share its name.
    pub fn site_archive_spec(&self) -> serde_json::Value {
        match &self.target {
            DbTarget::External { remote, .. } => serde_json::json!({
                "container_name": format!("dockpanel-extdb-{}", self.name),
                "db_name": self.name,
                "db_type": self.engine,
                "user": self.db_user,
                "password": self.password,
                "remote": remote,
            }),
            DbTarget::Container { .. } => serde_json::json!({
                "container_name": format!("dockpanel-db-{}", self.name),
                "db_name": self.name,
                "db_type": self.engine,
                "user": self.db_user,
                "password": self.password,
            }),
        }
    }
}

/// Load one database's target by id, with no ownership check: for background
/// paths that already selected the row under their own scope.
pub async fn load(
    db: &sqlx::PgPool,
    jwt_secret: &str,
    id: Uuid,
) -> Result<Option<DbInfo>, sqlx::Error> {
    let row: Option<DbRow> = sqlx::query_as(&format!(
        "SELECT {DB_TARGET_COLUMNS} FROM databases d {DB_TARGET_JOINS} WHERE d.id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| DbInfo::from_row(r, jwt_secret)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(external: bool) -> DbRow {
        (
            Uuid::nil(),
            "shop".into(),
            "postgres".into(),
            "shop".into(),
            "plaintext-legacy".into(),
            if external {
                None
            } else {
                Some("abc123".into())
            },
            Some(Uuid::nil()),
            external.then(Uuid::nil),
            external.then(|| "provisioned".to_string()),
            external.then(|| "rds".to_string()),
            external.then(|| "postgres".to_string()),
            external.then(|| "db.example.com".to_string()),
            external.then_some(5432),
            external.then(|| "require".to_string()),
            external.then(|| "PostgreSQL 17.2".to_string()),
        )
    }

    const JWT: &str = "test-jwt-secret-at-least-32-bytes-long-for-hkdf";

    #[test]
    fn a_container_row_keeps_its_old_shapes() {
        let info = DbInfo::from_row(row(false), JWT);
        assert!(!info.is_external());
        let (path, body) = info.dump_call(None);
        assert_eq!(path, "/db-backups/dump");
        assert_eq!(body["container_name"], "dockpanel-db-shop");
        assert!(body.get("target").is_none());
        let (path, _) = info.restore_call("f.sql.gz", "shop", None);
        assert_eq!(path, "/db-backups/shop/restore/f.sql.gz");
        assert!(info.external_query_body("SELECT 1").is_none());
        assert!(info.site_archive_spec().get("remote").is_none());
    }

    #[test]
    fn an_external_row_never_reaches_a_container_route() {
        let info = DbInfo::from_row(row(true), JWT);
        assert!(info.is_external());
        let (path, body) = info.dump_call(Some("k"));
        assert_eq!(path, "/external-db/dump");
        assert!(body.get("container_name").is_none());
        assert_eq!(body["target"]["host"], "db.example.com");
        assert_eq!(body["target"]["server_major"], 17);
        let (path, _) = info.restore_call("f.sql.gz", "shop", None);
        assert!(path.starts_with("/external-db/restore/"));
        let q = info.external_query_body("SELECT 1").unwrap();
        assert_eq!(q["target"]["tls_mode"], "require");
        // The site-archive spec names a container nothing ever creates.
        let spec = info.site_archive_spec();
        assert_eq!(spec["container_name"], "dockpanel-extdb-shop");
        assert!(spec.get("remote").is_some());
    }
}
