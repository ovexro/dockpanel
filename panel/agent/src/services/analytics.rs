//! Site analytics: turns a site's nginx logs into page views.
//!
//! Two sources, never mixed. `log` reads `{domain}.access.log`, which every site
//! has. `script` reads `{domain}.events.log`, written by the location the opt-in
//! snippet calls (see `services::nginx::with_analytics_block`).
//!
//! No client address leaves this module: a visitor is an HMAC of the address and
//! user agent under a salt the panel rotates every UTC day.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Bytes of log read per call. The caller loops while `more` is set.
const CHUNK_BYTES: u64 = 4 * 1024 * 1024;
/// How long a rotated file must have been silent before it counts as finished:
/// nginx keeps writing to it until logrotate's postrotate reopens the logs.
const ROTATED_QUIET_SECS: i64 = 60;
const MAX_PATH_CHARS: usize = 512;
const MAX_HOST_CHARS: usize = 253;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Log,
    Script,
}

impl Source {
    pub fn log_suffix(self) -> &'static str {
        match self {
            Source::Log => "access.log",
            Source::Script => "events.log",
        }
    }
}

#[derive(Deserialize)]
pub struct DeltaRequest {
    pub source: Source,
    /// Inode and offset the previous call returned; absent on the first one.
    pub inode: Option<u64>,
    pub offset: Option<u64>,
    /// Unix time up to which the log is known to have been read.
    pub read_until: Option<i64>,
    /// Lines before this are ignored. A re-created site must not inherit what a
    /// previous site of the same name left in the rotated log.
    pub not_before: i64,
    /// `YYYY-MM-DD` to salt.
    pub salts: HashMap<String, String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct PageView {
    pub ts: i64,
    pub visitor: String,
    pub path: String,
    /// `None` for a navigation inside the site, `""` for a direct visit.
    pub referrer: Option<String>,
    pub browser: &'static str,
    pub os: &'static str,
    pub device: &'static str,
    pub country: Option<String>,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct HourTotals {
    pub hour: i64,
    pub requests: i64,
    pub bytes: i64,
    pub s2xx: i64,
    pub s3xx: i64,
    pub s4xx: i64,
    pub s5xx: i64,
}

#[derive(Serialize, Debug, Default)]
pub struct Delta {
    pub inode: u64,
    pub offset: u64,
    pub read_until: i64,
    pub more: bool,
    pub pageviews: Vec<PageView>,
    pub hours: Vec<HourTotals>,
}

// ── Log line ─────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
struct Line<'a> {
    ip: &'a str,
    ts: i64,
    method: &'a str,
    target: &'a str,
    status: u16,
    bytes: i64,
    referrer: &'a str,
    user_agent: &'a str,
}

/// One nginx `combined` line. nginx writes a `"` inside a field as `\x22`, so a
/// bare quote is always a delimiter.
fn parse_line(line: &str) -> Option<Line<'_>> {
    let mut quoted = line.split('"');
    let head = quoted.next()?;
    let request = quoted.next()?;
    let numbers = quoted.next()?;
    let referrer = quoted.next()?;
    quoted.next()?;
    let user_agent = quoted.next()?;

    let ip = head.split(' ').next().filter(|s| !s.is_empty())?;
    let time = head.rsplit_once('[')?.1.split_once(']')?.0;
    let ts = DateTime::parse_from_str(time, "%d/%b/%Y:%H:%M:%S %z").ok()?.timestamp();

    let mut numbers = numbers.split_whitespace();
    let status = numbers.next()?.parse().ok()?;
    let bytes = numbers.next()?.parse().unwrap_or(0);

    // A malformed request (a TLS hello on port 80) has no method or target, but
    // it is still a request the server answered.
    let mut request = request.split(' ');
    Some(Line {
        ip,
        ts,
        method: request.next().unwrap_or(""),
        target: request.next().unwrap_or(""),
        status,
        bytes,
        referrer,
        user_agent,
    })
}

/// Undo percent-encoding, and with `log_escapes` nginx's `\xHH` too, then drop
/// control characters (Postgres refuses NUL in text) and cap the length.
fn clean_text(raw: &str, log_escapes: bool, max_chars: usize) -> String {
    let bytes = raw.as_bytes();
    let hex = |at: usize| {
        bytes
            .get(at..at + 2)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok())
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && let Some(b) = hex(i + 1) {
            out.push(b);
            i += 3;
        } else if log_escapes && bytes[i..].starts_with(b"\\x") && let Some(b) = hex(i + 2) {
            out.push(b);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out)
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn query_param<'a>(target: &'a str, name: &str) -> Option<&'a str> {
    target
        .split_once('?')?
        .1
        .split('&')
        .find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v))
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// See [`PageView::referrer`]. `own_hosts` are the site's names.
fn classify_referrer(host: &str, own_hosts: &[String]) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let own = own_hosts.iter().any(|o| {
        o.strip_prefix("*.").map_or(strip_www(o) == strip_www(&host), |zone| {
            host.strip_suffix(zone).is_some_and(|rest| rest.ends_with('.'))
        })
    });
    if own { None } else { Some(strip_www(&host).to_string()) }
}

/// The host of a `Referer` header, or `""` when there is none to speak of. The
/// client writes it, and the panel indexes it: a host longer than DNS allows
/// would be refused by the index, and the whole chunk with it.
fn referrer_host(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https" | "android-app"))
        .and_then(|u| u.host_str().map(str::to_string))
        .filter(|h| h.len() <= MAX_HOST_CHARS)
        .unwrap_or_default()
}

// ── What counts as a page view ───────────────────────────────────────────

const PAGE_EXTENSIONS: &[&str] = &["html", "htm", "php", "asp", "aspx", "jsp", "xhtml", "shtml"];

const NON_PAGE_PREFIXES: &[&str] = &[
    "/api/", "/wp-json/", "/wp-admin/", "/wp-content/", "/wp-includes/", "/_next/", "/_nuxt/",
    "/_dockpanel/", "/.well-known/", "/cdn-cgi/", "/@vite/", "/socket.io/",
];

const NON_PAGE_PATHS: &[&str] = &[
    "/api", "/wp-login.php", "/wp-cron.php", "/xmlrpc.php", "/health", "/healthz", "/ping", "/feed", "/feed/",
];

fn is_page_request(line: &Line<'_>) -> bool {
    if line.method != "GET" || !(200..300).contains(&line.status) && line.status != 304 {
        return false;
    }
    // The bot-protection challenge, answered in place of the page.
    if line.status == 202 {
        return false;
    }
    // A React Server Components fetch asks for the same path as the page.
    if query_param(line.target, "_rsc").is_some() {
        return false;
    }
    let path = line.target.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if NON_PAGE_PATHS.contains(&lower.as_str())
        || NON_PAGE_PREFIXES.iter().any(|p| lower.starts_with(p))
        || lower.ends_with("/feed/")
        || lower.ends_with("/feed")
    {
        return false;
    }
    // `/blog/v1.2-released` is a page: only a short alphanumeric tail with a
    // letter first is an extension.
    let last = lower.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext))
            if (1..=11).contains(&ext.len())
                && ext.starts_with(|c: char| c.is_ascii_alphabetic())
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            PAGE_EXTENSIONS.contains(&ext)
        }
        Some((_, "7z" | "3gp")) => false,
        _ => true,
    }
}

// ── User agent ───────────────────────────────────────────────────────────

const BOT_MARKS: &[&str] = &[
    "bot", "crawl", "spider", "slurp", "headless", "lighthouse", "preview", "monitor", "uptime",
    "pingdom", "scan", "facebookexternalhit", "python", "curl/", "wget/", "phantomjs", "selenium",
    "http://", "https://", "gptbot", "claude-", "chatgpt-user", "perplexity",
];

/// Every real browser identifies as `Mozilla/…`; most scripts do not bother.
fn is_bot(ua: &str) -> bool {
    if !ua.starts_with("Mozilla/") && !ua.starts_with("Opera/") {
        return true;
    }
    // "CUBOT" is a phone brand.
    let lower = ua.to_ascii_lowercase().replace("cubot", "");
    BOT_MARKS.iter().any(|m| lower.contains(m))
}

/// `(browser, os, device)`. Order matters: Edge and Opera also say Chrome, and
/// Chrome also says Safari.
fn classify_user_agent(ua: &str) -> (&'static str, &'static str, &'static str) {
    let has = |s: &str| ua.contains(s);
    let browser = if has("Edg/") || has("EdgA/") || has("EdgiOS/") {
        "Edge"
    } else if has("OPR/") || has("Opera") {
        "Opera"
    } else if has("SamsungBrowser/") {
        "Samsung Internet"
    } else if has("Firefox/") || has("FxiOS/") {
        "Firefox"
    } else if has("Chrome/") || has("CriOS/") {
        "Chrome"
    } else if has("Safari/") || has("iPhone") || has("iPad") {
        "Safari"
    } else {
        "Other"
    };
    let os = if has("iPhone") || has("iPad") || has("iPod") {
        "iOS"
    } else if has("Android") {
        "Android"
    } else if has("Windows") {
        "Windows"
    } else if has("CrOS") {
        "ChromeOS"
    } else if has("Mac OS X") || has("Macintosh") {
        "macOS"
    } else if has("Linux") || has("X11") {
        "Linux"
    } else {
        "Other"
    };
    let device = if has("iPad") || has("Tablet") || (has("Android") && !has("Mobile")) {
        "Tablet"
    } else if has("Mobi") || has("iPhone") || has("iPod") {
        "Mobile"
    } else {
        "Desktop"
    };
    (browser, os, device)
}

// ── Building the delta ───────────────────────────────────────────────────

struct Context<'a> {
    domain: &'a str,
    own_hosts: &'a [String],
    source: Source,
    not_before: i64,
    salts: &'a HashMap<String, String>,
    /// For a day the panel no longer has a salt for. The view still counts; its
    /// visitor just cannot be matched to one from another call.
    fallback_salt: [u8; 32],
    country: &'a dyn Fn(IpAddr) -> Option<String>,
}

impl Context<'_> {
    fn visitor(&self, line: &Line<'_>) -> String {
        let day = DateTime::<Utc>::from_timestamp(line.ts, 0)
            .map(|t| t.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let salt = self.salts.get(&day).map_or(&self.fallback_salt[..], |s| s.as_bytes());
        let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("HMAC takes any key length");
        for part in [self.domain, line.ip, line.user_agent] {
            mac.update(part.as_bytes());
            mac.update(&[0]);
        }
        hex::encode(&mac.finalize().into_bytes()[..16])
    }

    fn page_view(&self, line: &Line<'_>) -> Option<PageView> {
        if is_bot(line.user_agent) {
            return None;
        }
        let (path, referrer) = match self.source {
            Source::Log => {
                if !is_page_request(line) {
                    return None;
                }
                let path = line.target.split(['?', '#']).next()?;
                (clean_text(path, true, MAX_PATH_CHARS), referrer_host(line.referrer))
            }
            Source::Script => {
                // A throttled event is logged too, with its error status.
                if line.method != "GET" || line.status != 200 {
                    return None;
                }
                // Visitors write this query string, so take a path and a host
                // out of it and nothing else. The path is encoded twice: by the
                // browser in `location.pathname`, then by the snippet.
                let path = clean_text(query_param(line.target, "p")?, false, usize::MAX);
                let path = clean_text(path.split(['?', '#']).next()?, false, MAX_PATH_CHARS);
                let host = clean_text(query_param(line.target, "r").unwrap_or(""), false, MAX_HOST_CHARS);
                (path, referrer_host(&format!("https://{host}/")))
            }
        };
        if !path.starts_with('/') {
            return None;
        }
        let (browser, os, device) = classify_user_agent(line.user_agent);
        Some(PageView {
            ts: line.ts,
            visitor: self.visitor(line),
            path,
            referrer: classify_referrer(&referrer, self.own_hosts),
            browser,
            os,
            device,
            country: line.ip.parse().ok().and_then(|ip| (self.country)(ip)),
        })
    }

    fn consume(&self, text: &str, hours: &mut BTreeMap<i64, HourTotals>, out: &mut Delta) {
        for line in text.lines().filter_map(parse_line) {
            if line.ts < self.not_before {
                continue;
            }
            if self.source == Source::Log {
                let hour = line.ts - line.ts.rem_euclid(3600);
                let t = hours.entry(hour).or_insert_with(|| HourTotals { hour, ..Default::default() });
                t.requests += 1;
                t.bytes = t.bytes.saturating_add(line.bytes);
                match line.status {
                    200..=299 => t.s2xx += 1,
                    300..=399 => t.s3xx += 1,
                    400..=499 => t.s4xx += 1,
                    500..=599 => t.s5xx += 1,
                    _ => {}
                }
            }
            out.pageviews.extend(self.page_view(&line));
        }
    }
}

/// The complete lines of `path` from byte `from`, at most `limit` bytes, and the
/// offset after them, and whether the limit cut the read short. A line still
/// being written stays for the next call.
fn read_chunk(path: impl AsRef<std::path::Path>, from: u64, limit: u64) -> std::io::Result<(String, u64, bool)> {
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    let cut = buf.len() as u64 == limit;
    let end = match buf.iter().rposition(|&b| b == b'\n') {
        Some(nl) => nl + 1,
        // No line ends within a whole chunk: step over it rather than read the
        // same bytes for ever.
        None if cut => buf.len(),
        None => 0,
    };
    Ok((String::from_utf8_lossy(&buf[..end]).into_owned(), from + end as u64, cut))
}

/// The rotated log to read: the one the checkpoint is in, else the newest.
/// logrotate names it `{log}.1`, or `{log}-YYYYMMDD` with `dateext`, the default
/// on RHEL. Compressed ones are left alone.
fn rotated_log(log: &str, checkpoint: Option<u64>) -> Option<(std::path::PathBuf, std::fs::Metadata)> {
    let log = std::path::Path::new(log);
    let name = log.file_name()?.to_str()?;
    std::fs::read_dir(log.parent()?)
        .ok()?
        .flatten()
        .filter(|f| {
            f.file_name().to_str().and_then(|n| n.strip_prefix(name)).is_some_and(|rest| {
                rest == ".1"
                    || rest.strip_prefix('-').is_some_and(|d| {
                        d.len() >= 8 && d.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                    })
            })
        })
        .filter_map(|f| Some((f.path(), f.metadata().ok()?)))
        .max_by_key(|(_, m)| (Some(m.ino()) == checkpoint, m.mtime()))
}

fn collect_chunk(log: &str, req: &DeltaRequest, ctx: &Context<'_>, limit: u64, now: i64) -> std::io::Result<Delta> {
    let current_meta = std::fs::metadata(log).ok();
    let rotated = rotated_log(log, req.inode);
    let current_inode = current_meta.as_ref().map(|m| m.ino());

    // Which file, and from where. The rotated one is read when the checkpoint is in it, or
    // when it holds lines nobody has read (a first call, or a rotation the
    // panel slept through). An unknown inode alone does not prove the latter:
    // the log may have been deleted, so its last write has to be news.
    let resume = req.inode.zip(req.offset);
    let in_rotated = match (resume, &rotated) {
        (_, None) => None,
        (Some((inode, offset)), Some((p, m))) if inode == m.ino() => Some((p, m, offset)),
        (Some((inode, _)), _) if Some(inode) == current_inode => None,
        (_, Some((p, m))) => (m.mtime() > req.read_until.unwrap_or(i64::MIN)).then_some((p, m, 0)),
    };

    let mut out = Delta { read_until: req.read_until.unwrap_or(0), ..Default::default() };
    let mut hours = BTreeMap::new();

    if let Some((path, meta, offset)) = in_rotated {
        let (text, next, cut) = read_chunk(path, offset.min(meta.len()), limit)?;
        out.inode = meta.ino();
        out.offset = next;
        out.read_until = out.read_until.max(meta.mtime());
        // Move on only once nginx has let go of the file.
        out.more = cut || (current_meta.is_some() && now - meta.mtime() > ROTATED_QUIET_SECS);
        if !cut && out.more {
            out.inode = current_inode.unwrap_or(0);
            out.offset = 0;
        }
        ctx.consume(&text, &mut hours, &mut out);
    } else if let Some(meta) = &current_meta {
        let from = match resume {
            // Shorter than the checkpoint: truncated in place.
            Some((inode, offset)) if inode == meta.ino() && offset <= meta.len() => offset,
            _ => 0,
        };
        let (text, next, cut) = read_chunk(log, from, limit)?;
        out.inode = meta.ino();
        out.offset = next;
        out.read_until = out.read_until.max(meta.mtime());
        out.more = cut;
        ctx.consume(&text, &mut hours, &mut out);
    } else if let Some((inode, offset)) = resume {
        // No log at the moment; keep the caller's place.
        out.inode = inode;
        out.offset = offset;
    }

    out.hours = hours.into_values().collect();
    Ok(out)
}

/// Read the next chunk of a site's log. Blocking: call from `spawn_blocking`.
pub fn collect(domain: &str, own_hosts: &[String], req: &DeltaRequest) -> std::io::Result<Delta> {
    let geo = super::geoip::reader();
    let country = |ip: IpAddr| geo.as_ref().and_then(|g| super::geoip::country(g, ip));
    let ctx = Context {
        domain,
        own_hosts,
        source: req.source,
        not_before: req.not_before,
        salts: &req.salts,
        fallback_salt: rand::random(),
        country: &country,
    };
    let log = format!("/var/log/nginx/{domain}.{}", req.source.log_suffix());
    collect_chunk(&log, req, &ctx, CHUNK_BYTES, Utc::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn line(target: &str, status: u16, referrer: &str, ua: &str) -> String {
        format!(
            "203.0.113.9 - - [26/Dec/2026:10:15:00 +0000] \"GET {target} HTTP/1.1\" {status} 1000 \"{referrer}\" \"{ua}\"\n"
        )
    }

    fn request(source: Source) -> DeltaRequest {
        DeltaRequest {
            source,
            inode: None,
            offset: None,
            read_until: None,
            not_before: 0,
            salts: HashMap::from([("2026-12-26".to_string(), "salt".to_string())]),
        }
    }

    fn run(log: &str, req: &DeltaRequest, limit: u64, now: i64) -> Delta {
        let own = vec!["example.com".to_string(), "*.shop.example".to_string()];
        let ctx = Context {
            domain: "example.com",
            own_hosts: &own,
            source: req.source,
            not_before: req.not_before,
            salts: &req.salts,
            fallback_salt: [7; 32],
            country: &|_| Some("NL".to_string()),
        };
        collect_chunk(log, req, &ctx, limit, now).unwrap()
    }

    fn resume(req: &mut DeltaRequest, d: &Delta) {
        req.inode = Some(d.inode);
        req.offset = Some(d.offset);
        req.read_until = Some(d.read_until);
    }

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("dp-analytics-{name}-{}", std::process::id()));
            std::fs::remove_dir_all(&p).ok();
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        fn log(&self) -> String {
            self.0.join("a.log").to_str().unwrap().to_string()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn append(path: &str, text: &str) {
        std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap()
            .write_all(text.as_bytes()).unwrap();
    }

    fn is_page(target: &str, status: u16) -> bool {
        is_page_request(&parse_line(line(target, status, "-", CHROME).trim_end()).unwrap())
    }

    #[test]
    fn parses_a_combined_line_and_refuses_garbage() {
        let raw = line("/a?b=1", 200, "https://x.test/", CHROME);
        let l = parse_line(raw.trim_end()).unwrap();
        assert_eq!((l.ip, l.method, l.target, l.status, l.bytes), ("203.0.113.9", "GET", "/a?b=1", 200, 1000));
        assert_eq!(l.ts, 1798280100);
        assert!(parse_line("").is_none());
        assert!(parse_line("nonsense \" \" \" \"").is_none());
        // A TLS hello sent to port 80 is a request, not a page.
        let tls = parse_line(r#"1.2.3.4 - - [26/Dec/2026:10:15:00 +0000] "\x16\x03\x01" 400 150 "-" "-""#).unwrap();
        assert_eq!(tls.status, 400);
        assert!(!is_page_request(&tls));
        // A user name containing spaces and a bracket does not move the time.
        assert!(parse_line(r#"1.2.3.4 - a [b [26/Dec/2026:10:15:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x""#).is_some());
    }

    #[test]
    fn counts_pages_and_not_assets_apis_or_errors() {
        for page in ["/", "/about", "/index.php?x=1", "/blog/v1.2-released", "/docs/page.html", "/release-2.10"] {
            assert!(is_page(page, 200), "{page}");
        }
        for other in ["/app.js", "/a/b.woff2", "/logo.PNG", "/api/users", "/wp-json/x", "/wp-admin/a.php",
            "/_next/data/x", "/about?_rsc=abc", "/feed/", "/robots.txt", "/_dockpanel/e?p=/"] {
            assert!(!is_page(other, 200), "{other}");
        }
        assert!(is_page("/", 304));
        assert!(!is_page("/", 301));
        assert!(!is_page("/", 404));
    }

    #[test]
    fn a_challenge_is_not_a_page() {
        assert!(!is_page("/", 202));
    }

    #[test]
    fn a_referrer_too_long_for_a_host_is_dropped() {
        let host = |n: usize| format!("https://{}.example/", "a".repeat(n));
        assert_eq!(referrer_host(&host(5000)), "");
        assert_eq!(referrer_host(&host(40)), format!("{}.example", "a".repeat(40)));
    }

    #[test]
    fn both_sources_store_a_path_the_same_way() {
        let dir = Dir::new("encoded");
        append(&dir.log(), &line("/caf%C3%A9", 200, "-", CHROME));
        assert_eq!(run(&dir.log(), &request(Source::Log), 1 << 20, 0).pageviews[0].path, "/café");
        let dir = Dir::new("encoded-script");
        append(&dir.log(), &line("/_dockpanel/e?p=%2Fcaf%25C3%25A9&r=", 200, "-", CHROME));
        assert_eq!(run(&dir.log(), &request(Source::Script), 1 << 20, 0).pageviews[0].path, "/café");
    }

    #[test]
    fn follows_a_rotation_that_names_files_by_date() {
        let dir = Dir::new("dateext");
        let log = dir.log();
        append(&log, &line("/one", 200, "-", CHROME));
        let mut req = request(Source::Log);
        let now = Utc::now().timestamp();
        let d = run(&log, &req, 1 << 20, now);
        resume(&mut req, &d);

        append(&log, &line("/two", 200, "-", CHROME));
        std::fs::rename(&log, format!("{log}-20261227")).unwrap();
        append(&format!("{log}-20261220.gz"), "not a log");
        append(&log, &line("/three", 200, "-", CHROME));

        let d = run(&log, &req, 1 << 20, now + 600);
        assert_eq!(d.pageviews.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), ["/two"]);
        assert!(d.more);
        resume(&mut req, &d);
        let d = run(&log, &req, 1 << 20, now + 600);
        assert_eq!(d.pageviews.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), ["/three"]);
        resume(&mut req, &d);
        assert!(run(&log, &req, 1 << 20, now + 600).pageviews.is_empty());
    }

    #[test]
    fn tells_bots_from_browsers() {
        for bot in ["", "-", "curl/8.0", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 Safari/537.36", "Go-http-client/2.0"] {
            assert!(is_bot(bot), "{bot}");
        }
        assert!(!is_bot(CHROME));
        assert!(!is_bot("Mozilla/5.0 (Linux; Android 13; CUBOT P80) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36"));
    }

    #[test]
    fn classifies_browsers_that_claim_to_be_each_other() {
        assert_eq!(classify_user_agent(CHROME), ("Chrome", "Windows", "Desktop"));
        assert_eq!(classify_user_agent(&format!("{CHROME} Edg/131.0")).0, "Edge");
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1";
        assert_eq!(classify_user_agent(iphone), ("Safari", "iOS", "Mobile"));
        let tablet = "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
        assert_eq!(classify_user_agent(tablet), ("Chrome", "Android", "Tablet"));
    }

    #[test]
    fn referrers_are_hosts_and_internal_ones_are_not_direct() {
        let own = vec!["example.com".to_string(), "*.shop.example".to_string()];
        assert_eq!(classify_referrer(&referrer_host("https://www.google.com/search?q=secret"), &own), Some("google.com".into()));
        assert_eq!(classify_referrer(&referrer_host("-"), &own), Some(String::new()));
        assert_eq!(classify_referrer("www.example.com", &own), None);
        assert_eq!(classify_referrer("a.shop.example", &own), None);
        assert_eq!(classify_referrer("notshop.example", &own), Some("notshop.example".into()));
    }

    #[test]
    fn text_is_decoded_and_safe_to_store() {
        assert_eq!(clean_text("/caf%C3%A9", true, 99), "/café");
        assert_eq!(clean_text(r"/caf\xC3\xA9", true, 99), "/café");
        assert_eq!(clean_text("/a%00%0Ab", true, 99), "/ab");
        assert_eq!(clean_text("/100%", true, 99), "/100%");
        assert_eq!(clean_text("/%é", true, 99), "/%é");
        assert_eq!(clean_text("/ééé", true, 3), "/éé");
    }

    #[test]
    fn a_delta_counts_every_request_but_only_page_views_as_views() {
        let dir = Dir::new("totals");
        let log = dir.log();
        append(&log, &line("/a?token=secret", 200, "https://news.test/x", CHROME));
        append(&log, &line("/app.js", 200, "-", CHROME));
        append(&log, &line("/", 200, "-", "curl/8.0"));
        append(&log, &line("/missing", 404, "-", CHROME));
        append(&log, &line("/boom", 502, "-", CHROME));
        let d = run(&log, &request(Source::Log), 1 << 20, 0);
        assert_eq!(d.hours, vec![HourTotals {
            hour: 1798279200, requests: 5, bytes: 5000, s2xx: 3, s3xx: 0, s4xx: 1, s5xx: 1,
        }]);
        assert_eq!(d.pageviews.len(), 1);
        let v = &d.pageviews[0];
        assert_eq!((v.path.as_str(), v.referrer.as_deref(), v.country.as_deref()), ("/a", Some("news.test"), Some("NL")));
        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("203.0.113.9") && !json.contains("secret"), "{json}");
        assert!(!d.more);
    }

    #[test]
    fn visitors_match_within_a_day_and_not_across_salts() {
        let dir = Dir::new("visitors");
        let log = dir.log();
        append(&log, &line("/a", 200, "-", CHROME));
        append(&log, &line("/b", 200, "-", CHROME));
        append(&log, &line("/b", 200, "-", CHROME).replace("26/Dec", "27/Dec"));
        let mut req = request(Source::Log);
        req.salts.insert("2026-12-27".into(), "other".into());
        let d = run(&log, &req, 1 << 20, 0);
        assert_eq!(d.pageviews[0].visitor, d.pageviews[1].visitor);
        assert_ne!(d.pageviews[1].visitor, d.pageviews[2].visitor);
    }

    #[test]
    fn script_events_carry_the_page_and_ignore_throttled_hits() {
        let dir = Dir::new("script");
        let log = dir.log();
        append(&log, &line("/_dockpanel/e?p=%2Fpricing%3Fx%3D1&r=google.com&t=1", 200, "https://example.com/pricing", CHROME));
        append(&log, &line("/_dockpanel/e?p=%2Fnext&r=example.com&t=2", 200, "-", CHROME));
        append(&log, &line("/_dockpanel/e?p=%2Fthird&r=&t=3", 200, "-", CHROME));
        append(&log, &line("/_dockpanel/e?p=%2Fblocked&r=&t=4", 503, "-", CHROME));
        append(&log, &line("/_dockpanel/e?p=javascript:x&r=&t=5", 200, "-", CHROME));
        let d = run(&log, &request(Source::Script), 1 << 20, 0);
        let got: Vec<_> = d.pageviews.iter().map(|v| (v.path.as_str(), v.referrer.as_deref())).collect();
        assert_eq!(got, vec![("/pricing", Some("google.com")), ("/next", None), ("/third", Some(""))]);
        assert!(d.hours.is_empty());
    }

    #[test]
    fn a_half_written_line_is_left_for_the_next_call() {
        let dir = Dir::new("partial");
        let log = dir.log();
        let second = line("/two", 200, "-", CHROME);
        append(&log, &line("/one", 200, "-", CHROME));
        append(&log, &second[..40]);
        let mut req = request(Source::Log);
        let d = run(&log, &req, 1 << 20, 0);
        assert_eq!((d.pageviews.len(), d.more), (1, false));
        resume(&mut req, &d);
        append(&log, &second[40..]);
        let d = run(&log, &req, 1 << 20, 0);
        assert_eq!(d.pageviews.iter().map(|v| v.path.as_str()).collect::<Vec<_>>(), ["/two"]);
    }

    #[test]
    fn small_chunks_add_up_to_exactly_the_file() {
        let dir = Dir::new("chunks");
        let log = dir.log();
        for i in 0..50 {
            append(&log, &line(&format!("/p{i}"), 200, "-", CHROME));
        }
        let mut req = request(Source::Log);
        let (mut paths, mut calls) = (Vec::new(), 0);
        loop {
            let d = run(&log, &req, 1000, 0);
            resume(&mut req, &d);
            paths.extend(d.pageviews.into_iter().map(|v| v.path));
            calls += 1;
            assert!(calls < 100, "does not finish");
            if !d.more {
                break;
            }
        }
        assert!(calls > 5);
        assert_eq!(paths, (0..50).map(|i| format!("/p{i}")).collect::<Vec<_>>());
    }

    #[test]
    fn a_rotation_loses_nothing_and_repeats_nothing() {
        let dir = Dir::new("rotate");
        let log = dir.log();
        append(&log, &line("/one", 200, "-", CHROME));
        let mut req = request(Source::Log);
        let d = run(&log, &req, 1 << 20, 0);
        resume(&mut req, &d);

        append(&log, &line("/two", 200, "-", CHROME));
        std::fs::rename(&log, format!("{log}.1")).unwrap();
        append(&log, &line("/three", 200, "-", CHROME));

        // Just rotated: nginx may still be writing to the old file.
        let now = Utc::now().timestamp();
        let d = run(&log, &req, 1 << 20, now);
        assert_eq!((d.pageviews.len(), d.pageviews[0].path.as_str(), d.more), (1, "/two", false));
        resume(&mut req, &d);
        append(&format!("{log}.1"), &line("/late", 200, "-", CHROME));

        let mut paths = Vec::new();
        for _ in 0..5 {
            let d = run(&log, &req, 1 << 20, now + 600);
            resume(&mut req, &d);
            paths.extend(d.pageviews.into_iter().map(|v| v.path));
        }
        assert_eq!(paths, ["/late", "/three"]);
    }

    #[test]
    fn a_deleted_log_does_not_replay_the_rotated_one() {
        let dir = Dir::new("deleted");
        let log = dir.log();
        append(&format!("{log}.1"), &line("/old", 200, "-", CHROME));
        append(&log, &line("/one", 200, "-", CHROME));
        let mut req = request(Source::Log);
        let late = Utc::now().timestamp() + 600;
        let mut first = Vec::new();
        for _ in 0..3 {
            let d = run(&log, &req, 1 << 20, late);
            resume(&mut req, &d);
            first.extend(d.pageviews.into_iter().map(|v| v.path));
        }
        // The first collection reaches back into the rotated file.
        assert_eq!(first, ["/old", "/one"]);

        // Keep the old inode alive so the new file cannot be given the same one.
        std::fs::rename(&log, dir.0.join("elsewhere")).unwrap();
        append(&log, &line("/two", 200, "-", CHROME));
        let d = run(&log, &req, 1 << 20, late);
        assert_eq!(d.pageviews.iter().map(|v| v.path.as_str()).collect::<Vec<_>>(), ["/two"]);
    }

    #[test]
    fn a_new_site_does_not_inherit_an_older_ones_lines() {
        let dir = Dir::new("inherit");
        let log = dir.log();
        append(&log, &line("/old", 200, "-", CHROME));
        let mut req = request(Source::Log);
        req.not_before = 1798280101;
        let d = run(&log, &req, 1 << 20, 0);
        assert!(d.pageviews.is_empty() && d.hours.is_empty());
        assert!(d.offset > 0);
    }

    #[test]
    fn a_missing_log_keeps_the_callers_place() {
        let dir = Dir::new("missing");
        let mut req = request(Source::Script);
        assert_eq!(run(&dir.log(), &req, 1 << 20, 0).inode, 0);
        (req.inode, req.offset) = (Some(5), Some(9));
        let d = run(&dir.log(), &req, 1 << 20, 0);
        assert_eq!((d.inode, d.offset, d.more), (5, 9, false));
    }
}
