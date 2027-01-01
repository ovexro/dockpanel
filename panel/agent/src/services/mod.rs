pub mod accounts;
pub mod analytics;
pub mod geoip;
pub mod agent_unit;
pub mod site_user;
pub mod site_repo;
pub mod app_process;
pub mod app_sidecar;
pub mod command_filter;
pub mod backups;
pub mod backup_drill;
pub mod backup_verify;
pub mod cms;
pub mod compose;
pub mod crontab;
pub mod cpu_sampler;
pub mod database;
pub mod external_db;
pub mod database_backup;
pub mod deploy;
pub mod diagnostics;
pub mod docker_apps;
pub mod encryption;
pub mod env_exec;
pub mod files;
pub mod fpm_pools;
pub mod firewall;
pub mod git_build;
pub mod image_optimize;
pub mod host_env;
pub mod image_scanner;
pub mod kept_volumes;
pub mod logs;
pub mod sbom_scanner;
pub mod migration;
pub mod nginx;
pub mod ownership;
pub mod phone_home;
pub mod pkg;
pub mod remote_backup;
pub mod security;
pub mod security_scanner;
pub mod sftp_accounts;
pub mod smtp;
pub mod ssl;
pub mod ssrf_guard;
pub mod staging;
pub mod volume_backup;
pub mod waf_rules;
pub mod wordpress;
pub mod wp_vulnerability;

/// The first `max` bytes of `s`, shortened to a whole character: slicing at a
/// fixed byte panics in the middle of one (GH #263).
pub fn clip(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod clip_tests {
    #[test]
    fn clip_never_splits_a_character() {
        let s = "ab\u{09ac}\u{09be}";
        assert_eq!(super::clip(s, 3), "ab");
        assert_eq!(super::clip(s, 5), "ab\u{09ac}");
        assert_eq!(super::clip(s, 99), s);
    }
}
