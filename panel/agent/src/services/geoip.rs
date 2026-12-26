//! IP-to-country lookups for site analytics, from DB-IP's free Country Lite
//! database (CC BY 4.0: whatever shows the result must link to db-ip.com).
//!
//! The lookup happens on this server, so no visitor's address is sent anywhere.
//! Everything degrades to "unknown": analytics work without the file.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use chrono::{Datelike, Utc};
use maxminddb::{path, Reader};

use crate::safe_cmd::safe_command;

pub type Db = Reader<Vec<u8>>;

const DIR: &str = "/var/lib/dockpanel/geoip";
const FILE: &str = "/var/lib/dockpanel/geoip/dbip-country-lite.mmdb";
/// Published monthly.
const MAX_AGE: Duration = Duration::from_secs(32 * 86_400);
/// A server without a route to db-ip.com must not try on every collection.
const RETRY_AFTER: Duration = Duration::from_secs(6 * 3600);
/// The archive is about 4 MB.
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;

static READER: LazyLock<RwLock<Option<Arc<Db>>>> = LazyLock::new(|| RwLock::new(open()));
static LAST_ATTEMPT: tokio::sync::Mutex<Option<std::time::Instant>> = tokio::sync::Mutex::const_new(None);

fn open() -> Option<Arc<Db>> {
    if !Path::new(FILE).exists() {
        return None;
    }
    Reader::open_readfile(FILE)
        .inspect_err(|e| tracing::warn!("Could not read {FILE}: {e}"))
        .ok()
        .map(Arc::new)
}

pub fn reader() -> Option<Arc<Db>> {
    READER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn country(db: &Db, ip: IpAddr) -> Option<String> {
    let code: Option<&str> = db.lookup(ip).ok()?.decode_path(&path!["country", "iso_code"]).ok()?;
    code.filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) && *c != "ZZ")
        .map(str::to_string)
}

fn is_fresh() -> bool {
    std::fs::metadata(FILE)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < MAX_AGE)
}

/// Fetch the database when it is missing or a month old. May take two minutes:
/// run it detached, or a caller that gives up takes the download with it.
pub async fn ensure_fresh() {
    if is_fresh() {
        return;
    }
    // Held for the whole download: someone else is on it.
    let Ok(mut last) = LAST_ATTEMPT.try_lock() else { return };
    if is_fresh() || last.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
        return;
    }
    *last = Some(std::time::Instant::now());
    match download().await {
        Ok(db) => {
            *READER.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(db));
            tracing::info!("IP-to-country database updated");
        }
        Err(e) => tracing::warn!("IP-to-country database not updated, keeping what is there: {e}"),
    }
}

/// The URL for `months_back` months before this one.
fn url_for(year: i32, month: u32, months_back: u32) -> String {
    let n = year as i64 * 12 + month as i64 - 1 - months_back as i64;
    format!(
        "https://download.db-ip.com/free/dbip-country-lite-{:04}-{:02}.mmdb.gz",
        n.div_euclid(12),
        n.rem_euclid(12) + 1
    )
}

async fn download() -> Result<Db, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let now = Utc::now();
    let mut failure = String::new();
    // On the first of a month the new file may not be out yet.
    for back in 0..2 {
        let url = url_for(now.year(), now.month(), back);
        match fetch(&client, &url).await {
            Ok(body) => return install(body).await,
            Err(e) => failure = format!("{url}: {e}"),
        }
    }
    Err(failure)
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    use tokio_stream::StreamExt;
    let resp = client.get(url).send().await.and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
    let mut stream = resp.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk.map_err(|e| e.to_string())?);
        if body.len() > MAX_DOWNLOAD {
            return Err("larger than expected".into());
        }
    }
    Ok(body)
}

/// Unpack beside the live file, prove it answers, then swap it in.
async fn install(archive: Vec<u8>) -> Result<Db, String> {
    let fresh = format!("{FILE}.new");
    let packed = format!("{fresh}.gz");
    tokio::fs::create_dir_all(DIR).await.map_err(|e| e.to_string())?;
    tokio::fs::write(&packed, archive).await.map_err(|e| e.to_string())?;
    let out = safe_command("gunzip").args(["-f", &packed]).output().await.map_err(|e| e.to_string())?;
    if !out.status.success() {
        tokio::fs::remove_file(&packed).await.ok();
        return Err(format!("gunzip: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let db = Reader::open_readfile(&fresh).map_err(|e| e.to_string());
    match db {
        Ok(db) if country(&db, IpAddr::from([8, 8, 8, 8])).is_some() => {
            tokio::fs::rename(&fresh, FILE).await.map_err(|e| e.to_string())?;
            Ok(db)
        }
        other => {
            tokio::fs::remove_file(&fresh).await.ok();
            Err(other.err().unwrap_or_else(|| "the file has no country data".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_previous_month_crosses_a_year() {
        assert!(url_for(2026, 12, 0).ends_with("lite-2026-12.mmdb.gz"));
        assert!(url_for(2027, 1, 1).ends_with("lite-2026-12.mmdb.gz"));
    }

    /// Against a real file: `DBIP_MMDB=/path cargo test geoip -- --ignored`.
    #[test]
    #[ignore]
    fn a_real_database_answers() {
        let db = Reader::open_readfile(std::env::var("DBIP_MMDB").unwrap()).unwrap();
        assert_eq!(country(&db, "8.8.8.8".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(country(&db, "10.0.0.1".parse().unwrap()), None);
    }
}
