//! Tenant disk usage breakdown & per-site/worker systemd resource metrics.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use crate::safe_cmd::safe_command;

#[derive(serde::Serialize)]
pub struct DomainDiskEntry {
    pub domain: String,
    pub bytes: u64,
}

#[derive(serde::Serialize)]
pub struct DbDiskEntry {
    pub name: String,
    pub engine: String,
    pub bytes: u64,
}

#[derive(serde::Serialize)]
pub struct TenantDiskReport {
    pub files_bytes: u64,
    pub databases_bytes: u64,
    pub mail_bytes: u64,
    pub total_bytes: u64,
    pub sites: Vec<DomainDiskEntry>,
    pub databases: Vec<DbDiskEntry>,
    pub mail_domains: Vec<DomainDiskEntry>,
}

#[derive(serde::Deserialize)]
pub struct DbDiskQuery {
    pub name: String,
    pub engine: String,
    #[serde(default)]
    pub container_id: Option<String>,
}

#[derive(serde::Serialize, Clone)]
pub struct SiteUnitMetric {
    pub domain: String,
    pub unit_name: String,
    pub unit_kind: String,
    pub active_state: String,
    pub cpu_pct: f32,
    pub mem_bytes: u64,
    pub tasks: i32,
}

/// Safe recursive directory size walker that never follows symlinks (`lstat`),
/// bounded in depth and entry count so a pathological tree cannot stall the agent.
pub fn dir_size_bytes(root: &Path) -> u64 {
    const MAX_ENTRIES: usize = 250_000;
    const MAX_DEPTH: usize = 64;
    if !root.exists() {
        return 0;
    }
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((path, depth)) = stack.pop() {
        if depth > MAX_DEPTH || visited >= MAX_ENTRIES {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
            visited += 1;
        } else if meta.is_dir() {
            visited += 1;
            let Ok(entries) = std::fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.flatten() {
                if visited >= MAX_ENTRIES {
                    break;
                }
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    total
}

async fn measure_docker_db_bytes(container_id: &str) -> u64 {
    if container_id.is_empty() {
        return 0;
    }
    let out = safe_command("docker")
        .args(["inspect", "--size", "--format", "{{.SizeRw}}", container_id])
        .output()
        .await;
    if let Ok(o) = out {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Ok(n) = s.parse::<u64>() {
                return n;
            }
        }
    }
    0
}

async fn measure_local_mysql_db_bytes(db_name: &str) -> u64 {
    if !db_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return 0;
    }
    let path = std::path::PathBuf::from(format!("/var/lib/mysql/{db_name}"));
    if path.is_dir() {
        return dir_size_bytes(&path);
    }
    0
}

/// Compute a tenant's disk breakdown across site webroots, maildirs, and databases.
pub async fn measure_tenant_disk(
    site_domains: &[String],
    mail_domains: &[String],
    databases: &[DbDiskQuery],
) -> TenantDiskReport {
    let mut sites = Vec::with_capacity(site_domains.len());
    let mut files_bytes: u64 = 0;
    for d in site_domains {
        if !crate::routes::is_valid_domain(d) {
            continue;
        }
        let dir = std::path::PathBuf::from(format!("/var/www/{d}"));
        let bytes = tokio::task::spawn_blocking(move || dir_size_bytes(&dir))
            .await
            .unwrap_or(0);
        files_bytes = files_bytes.saturating_add(bytes);
        sites.push(DomainDiskEntry { domain: d.clone(), bytes });
    }

    let mut mail_entries = Vec::with_capacity(mail_domains.len());
    let mut mail_bytes: u64 = 0;
    for d in mail_domains {
        if !crate::routes::is_valid_domain(d) {
            continue;
        }
        let dir = std::path::PathBuf::from(format!("/var/vmail/{d}"));
        let bytes = tokio::task::spawn_blocking(move || dir_size_bytes(&dir))
            .await
            .unwrap_or(0);
        mail_bytes = mail_bytes.saturating_add(bytes);
        mail_entries.push(DomainDiskEntry { domain: d.clone(), bytes });
    }

    let mut db_entries = Vec::with_capacity(databases.len());
    let mut databases_bytes: u64 = 0;
    for db in databases {
        let bytes = if let Some(cid) = db.container_id.as_deref().filter(|s| !s.is_empty()) {
            measure_docker_db_bytes(cid).await
        } else if db.engine.eq_ignore_ascii_case("mysql") || db.engine.eq_ignore_ascii_case("mariadb") {
            let name = db.name.clone();
            tokio::task::spawn_blocking(move || dir_size_bytes(Path::new(&format!("/var/lib/mysql/{name}"))))
                .await
                .unwrap_or(0)
        } else {
            measure_local_mysql_db_bytes(&db.name).await
        };
        databases_bytes = databases_bytes.saturating_add(bytes);
        db_entries.push(DbDiskEntry {
            name: db.name.clone(),
            engine: db.engine.clone(),
            bytes,
        });
    }

    let total_bytes = files_bytes
        .saturating_add(databases_bytes)
        .saturating_add(mail_bytes);

    TenantDiskReport {
        files_bytes,
        databases_bytes,
        mail_bytes,
        total_bytes,
        sites,
        databases: db_entries,
        mail_domains: mail_entries,
    }
}

/// Previous `CPUUsageNSec` readings per systemd unit so we can calculate real CPU%.
fn cpu_prev_cache() -> &'static Mutex<HashMap<String, (u64, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (u64, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Parse key=value lines returned by `systemctl show`.
pub(crate) fn parse_systemd_props(stdout: &str) -> HashMap<String, String> {
    stdout
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

fn compute_unit_cpu_pct(unit: &str, cpu_nsec: u64, now: Instant) -> f32 {
    let Ok(mut guard) = cpu_prev_cache().lock() else {
        return 0.0;
    };
    let pct = if let Some((prev_ns, prev_t)) = guard.get(unit) {
        let dt_ns = now.saturating_duration_since(*prev_t).as_nanos() as u64;
        if dt_ns > 0 && cpu_nsec >= *prev_ns {
            let delta = cpu_nsec - *prev_ns;
            ((delta as f64 / dt_ns as f64) * 100.0).clamp(0.0, 10000.0) as f32
        } else {
            0.0
        }
    } else {
        0.0
    };
    guard.insert(unit.to_string(), (cpu_nsec, now));
    (pct * 10.0).round() / 10.0
}

/// Discover managed systemd units (main app + background workers) belonging to `domain`.
pub(crate) fn discover_site_units(domain: &str) -> Vec<(String, String)> {
    let slug = domain.replace('.', "-");
    let app_unit = format!("dockpanel-app-{slug}.service");
    let worker_prefix = format!("dockpanel-worker-{slug}-");
    let mut units = Vec::new();

    if let Some(owned) = crate::services::app_process::owned_service_name(domain) {
        units.push((format!("{owned}.service"), "app".to_string()));
    } else if Path::new(&format!("/etc/systemd/system/{app_unit}")).exists() {
        units.push((app_unit, "app".to_string()));
    }

    if let Ok(rd) = std::fs::read_dir("/etc/systemd/system") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&worker_prefix) && name.ends_with(".service") {
                units.push((name, "worker".to_string()));
            }
        }
    }
    units.sort();
    units.dedup();
    units
}

async fn inspect_systemd_unit(domain: &str, unit_name: &str, unit_kind: &str) -> Option<SiteUnitMetric> {
    let out = safe_command("systemctl")
        .args([
            "show",
            unit_name,
            "--property=ActiveState,MemoryCurrent,CPUUsageNSec,TasksCurrent",
        ])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let props = parse_systemd_props(&String::from_utf8_lossy(&out.stdout));
    let active_state = props
        .get("ActiveState")
        .cloned()
        .unwrap_or_else(|| "inactive".to_string());
    let mem_bytes = props
        .get("MemoryCurrent")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v < u64::MAX / 2)
        .unwrap_or(0);
    let cpu_nsec = props
        .get("CPUUsageNSec")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v < u64::MAX / 2)
        .unwrap_or(0);
    let tasks = props
        .get("TasksCurrent")
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|&v| v >= 0 && v < 1_000_000)
        .unwrap_or(0);
    let cpu_pct = if active_state == "active" {
        compute_unit_cpu_pct(unit_name, cpu_nsec, Instant::now())
    } else {
        0.0
    };
    Some(SiteUnitMetric {
        domain: domain.to_string(),
        unit_name: unit_name.to_string(),
        unit_kind: unit_kind.to_string(),
        active_state,
        cpu_pct,
        mem_bytes,
        tasks,
    })
}

/// Collect live CPU/RAM/task metrics for all managed app and worker systemd units
/// belonging to `domains`.
pub async fn collect_site_unit_metrics(domains: &[String]) -> Vec<SiteUnitMetric> {
    let mut results = Vec::new();
    for domain in domains {
        if !crate::routes::is_valid_domain(domain) {
            continue;
        }
        let units = discover_site_units(domain);
        for (unit_name, unit_kind) in units {
            if let Some(m) = inspect_systemd_unit(domain, &unit_name, &unit_kind).await {
                results.push(m);
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_size_counts_regular_files_and_skips_symlinks() {
        let dir = std::env::temp_dir().join(format!("dp-usage-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"12345").unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"1234567890").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", dir.join("link")).unwrap();
        assert_eq!(dir_size_bytes(&dir), 15);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_systemd_props_reads_key_values() {
        let raw = "ActiveState=active\nMemoryCurrent=1048576\nCPUUsageNSec=500000000\nTasksCurrent=4\n";
        let m = parse_systemd_props(raw);
        assert_eq!(m.get("ActiveState").map(String::as_str), Some("active"));
        assert_eq!(m.get("MemoryCurrent").map(String::as_str), Some("1048576"));
        assert_eq!(m.get("TasksCurrent").map(String::as_str), Some("4"));
    }
}
