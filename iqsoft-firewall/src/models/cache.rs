use crate::models::av::normalize_cidr;
use crate::models::dnsfilter::{normalize_domain, validate_comment};
use serde::{Deserialize, Serialize};

pub const MIN_PORT: i64 = 1024;
pub const MAX_PORT: i64 = 65_535;
pub const MIN_RAM_MB: i64 = 16;
pub const MAX_RAM_MB: i64 = 65_536;
pub const MAX_DISK_MB: i64 = 4_194_304;
pub const MIN_OBJECT_MB: i64 = 1;
pub const MAX_OBJECT_MB: i64 = 4_096;
pub const MAX_DEFAULT_TTL_SECS: i64 = 604_800;
pub const MIN_MAX_TTL_SECS: i64 = 60;
pub const MAX_MAX_TTL_SECS: i64 = 2_592_000;
pub const MIN_HIGH_WATERMARK: i64 = 51;
pub const MAX_HIGH_WATERMARK: i64 = 100;
pub const MIN_LOW_WATERMARK: i64 = 50;
pub const MAX_LOW_WATERMARK: i64 = 99;
pub const MIN_UNUSED_DAYS: i64 = 1;
pub const MAX_UNUSED_DAYS: i64 = 365;
pub const MAX_ONE_HIT_MINUTES: i64 = 1_440;
pub const MIN_FREE_DISK_PCT: i64 = 1;
pub const MAX_FREE_DISK_PCT: i64 = 50;
pub const MAX_STALE_GRACE_SECS: i64 = 86_400;
pub const MIN_CONNECTIONS: i64 = 16;
pub const MAX_CONNECTIONS: i64 = 65_535;
pub const MIN_PRIORITY: i64 = 1;
pub const MAX_PRIORITY: i64 = 10_000;
pub const MAX_DIR_LEN: usize = 200;
pub const MAX_EXTENSION_LEN: usize = 16;

const SYSTEM_DIRS: [&str; 16] = [
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run",
    "/sbin", "/sys", "/usr", "/var", "/tmp",
];

fn default_false() -> bool {
    false
}

fn default_true() -> bool {
    true
}

fn default_http_port() -> i64 {
    3130
}

fn default_https_port() -> i64 {
    3131
}

fn default_ram_mb() -> i64 {
    128
}

fn default_disk_mb() -> i64 {
    2048
}

fn default_max_object_mb() -> i64 {
    64
}

fn default_default_ttl_secs() -> i64 {
    300
}

fn default_max_ttl_secs() -> i64 {
    86_400
}

fn default_high_watermark_pct() -> i64 {
    95
}

fn default_low_watermark_pct() -> i64 {
    90
}

fn default_unused_days() -> i64 {
    7
}

fn default_one_hit_minutes() -> i64 {
    60
}

fn default_min_free_disk_pct() -> i64 {
    10
}

fn default_stale_grace_secs() -> i64 {
    3600
}

fn default_max_connections() -> i64 {
    1000
}

fn default_av_recheck() -> String {
    "on_hit".to_string()
}

fn default_cache_dir() -> String {
    "/var/cache/iqsoft-proxy".to_string()
}

fn default_ca_dir() -> String {
    "/var/lib/iqsoft-firewall/webcache-ca".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CacheSettings {
    #[serde(default = "default_false")]
    pub enabled: bool,

    #[serde(default = "default_false")]
    pub https_enabled: bool,

    #[serde(default = "default_http_port")]
    pub http_port: i64,

    #[serde(default = "default_https_port")]
    pub https_port: i64,

    #[serde(default = "default_ram_mb")]
    pub ram_mb: i64,

    #[serde(default = "default_disk_mb")]
    pub disk_mb: i64,

    #[serde(default = "default_max_object_mb")]
    pub max_object_mb: i64,

    #[serde(default = "default_default_ttl_secs")]
    pub default_ttl_secs: i64,

    #[serde(default = "default_max_ttl_secs")]
    pub max_ttl_secs: i64,

    #[serde(default = "default_high_watermark_pct")]
    pub high_watermark_pct: i64,

    #[serde(default = "default_low_watermark_pct")]
    pub low_watermark_pct: i64,

    #[serde(default = "default_unused_days")]
    pub unused_days: i64,

    #[serde(default = "default_one_hit_minutes")]
    pub one_hit_minutes: i64,

    #[serde(default = "default_min_free_disk_pct")]
    pub min_free_disk_pct: i64,

    #[serde(default = "default_stale_grace_secs")]
    pub stale_grace_secs: i64,

    #[serde(default = "default_max_connections")]
    pub max_connections: i64,

    #[serde(default = "default_true")]
    pub scan_with_av: bool,

    #[serde(default = "default_av_recheck")]
    pub av_recheck: String,

    #[serde(default = "default_false")]
    pub clear_on_disable: bool,

    #[serde(default = "default_cache_dir")]
    pub cache_dir: String,

    #[serde(default = "default_ca_dir")]
    pub ca_dir: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CacheRule {
    pub id: Option<i64>,

    #[serde(default = "default_rule_priority")]
    pub priority: i64,

    #[serde(default = "default_true")]
    pub enabled: bool,

    pub match_kind: String,

    pub match_value: String,

    #[serde(default = "default_rule_action")]
    pub action: String,

    #[serde(default = "default_rule_class")]
    pub class: String,

    #[serde(default)]
    pub ttl_secs: Option<i64>,

    #[serde(default)]
    pub max_object_mb: Option<i64>,

    #[serde(default)]
    pub comment: Option<String>,
}

fn default_rule_priority() -> i64 {
    100
}

fn default_rule_action() -> String {
    "cache".to_string()
}

fn default_rule_class() -> String {
    "normal".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CacheException {
    pub id: Option<i64>,

    pub kind: String,

    pub value: String,

    pub comment: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TlsBypass {
    pub id: Option<i64>,

    pub domain: String,

    #[serde(default)]
    pub builtin: bool,

    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CaRecord {
    pub cert_pem: String,

    pub fingerprint_sha256: String,

    pub not_before: i64,

    pub not_after: i64,

    pub created_at: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct CacheDaily {
    #[serde(default)]
    pub day: String,

    #[serde(default)]
    pub hits: i64,

    #[serde(default)]
    pub misses: i64,

    #[serde(default)]
    pub bypassed: i64,

    #[serde(default)]
    pub stores: i64,

    #[serde(default)]
    pub evictions: i64,

    #[serde(default)]
    pub bytes_from_cache: i64,

    #[serde(default)]
    pub bytes_from_origin: i64,
}

pub fn normalize_av_recheck(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "never" => Some("never"),
        "on_hit" => Some("on_hit"),
        "background" => Some("background"),
        _ => None,
    }
}

pub fn normalize_rule_kind(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "domain" => Some("domain"),
        "content_type" => Some("content_type"),
        "extension" => Some("extension"),
        "cidr" => Some("cidr"),
        _ => None,
    }
}

pub fn normalize_rule_action(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "cache" => Some("cache"),
        "never" => Some("never"),
        "pin" => Some("pin"),
        _ => None,
    }
}

pub fn normalize_rule_class(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "high" => Some("high"),
        "normal" => Some("normal"),
        "low" => Some("low"),
        _ => None,
    }
}

pub fn normalize_exception_kind(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "domain" => Some("domain"),
        "cidr" => Some("cidr"),
        _ => None,
    }
}

pub fn normalize_content_type(value: &str) -> Option<String> {
    let text = value.trim().to_ascii_lowercase();

    let (main, sub) = text.split_once('/')?;

    let valid_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 127
            && part
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '+' | '-'))
    };

    if valid_part(main) && (sub == "*" || valid_part(sub)) {
        Some(text)
    } else {
        None
    }
}

pub fn normalize_extension(value: &str) -> Option<String> {
    let text = value.trim().trim_start_matches('.').to_ascii_lowercase();

    if text.is_empty()
        || text.len() > MAX_EXTENSION_LEN
        || !text.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return None;
    }

    Some(text)
}

pub fn normalize_dir(label: &str, value: &str) -> Result<String, String> {
    let mut path = value.trim().to_string();

    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }

    if path.len() < 2 || path.len() > MAX_DIR_LEN {
        return Err(format!(
            "{} must be between 2 and {} characters",
            label, MAX_DIR_LEN
        ));
    }

    if !path.starts_with('/') {
        return Err(format!("{} must be an absolute path starting with /", label));
    }

    if path.contains("..") {
        return Err(format!("{} cannot contain '..'", label));
    }

    if path.contains("//") {
        return Err(format!("{} cannot contain '//'", label));
    }

    if path.split('/').any(|part| part == ".") {
        return Err(format!("{} cannot contain '.' as a folder name", label));
    }

    if !path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
    {
        return Err(format!(
            "{} can only contain letters, numbers and . _ - /",
            label
        ));
    }

    if SYSTEM_DIRS.contains(&path.as_str()) {
        return Err(format!(
            "{} cannot be the system folder {}. Use a folder of its own",
            label, path
        ));
    }

    Ok(path)
}

fn folders_overlap(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{}/", b)) || b.starts_with(&format!("{}/", a))
}

fn check_range(label: &str, value: i64, min: i64, max: i64) -> Result<(), String> {
    if value < min || value > max {
        return Err(format!("{} must be between {} and {}", label, min, max));
    }

    Ok(())
}

pub fn clean_settings(mut settings: CacheSettings) -> Result<CacheSettings, String> {
    settings.av_recheck = normalize_av_recheck(&settings.av_recheck)
        .ok_or("Antivirus recheck must be 'never', 'on_hit' or 'background'")?
        .to_string();

    check_range("HTTP port", settings.http_port, MIN_PORT, MAX_PORT)?;
    check_range("HTTPS port", settings.https_port, MIN_PORT, MAX_PORT)?;
    check_range("RAM size (MB)", settings.ram_mb, MIN_RAM_MB, MAX_RAM_MB)?;
    check_range("Disk size (MB)", settings.disk_mb, 0, MAX_DISK_MB)?;
    check_range(
        "Largest cached file (MB)",
        settings.max_object_mb,
        MIN_OBJECT_MB,
        MAX_OBJECT_MB,
    )?;
    check_range(
        "Default cache time (seconds)",
        settings.default_ttl_secs,
        0,
        MAX_DEFAULT_TTL_SECS,
    )?;
    check_range(
        "Maximum cache time (seconds)",
        settings.max_ttl_secs,
        MIN_MAX_TTL_SECS,
        MAX_MAX_TTL_SECS,
    )?;
    check_range(
        "High watermark (%)",
        settings.high_watermark_pct,
        MIN_HIGH_WATERMARK,
        MAX_HIGH_WATERMARK,
    )?;
    check_range(
        "Low watermark (%)",
        settings.low_watermark_pct,
        MIN_LOW_WATERMARK,
        MAX_LOW_WATERMARK,
    )?;
    check_range(
        "Remove unused files after (days)",
        settings.unused_days,
        MIN_UNUSED_DAYS,
        MAX_UNUSED_DAYS,
    )?;
    check_range(
        "Remove never-reused files after (minutes)",
        settings.one_hit_minutes,
        0,
        MAX_ONE_HIT_MINUTES,
    )?;
    check_range(
        "Minimum free disk (%)",
        settings.min_free_disk_pct,
        MIN_FREE_DISK_PCT,
        MAX_FREE_DISK_PCT,
    )?;
    check_range(
        "Serve-stale time (seconds)",
        settings.stale_grace_secs,
        0,
        MAX_STALE_GRACE_SECS,
    )?;
    check_range(
        "Maximum connections",
        settings.max_connections,
        MIN_CONNECTIONS,
        MAX_CONNECTIONS,
    )?;

    if settings.http_port == settings.https_port {
        return Err("HTTP and HTTPS ports must be different".into());
    }

    if settings.default_ttl_secs > settings.max_ttl_secs {
        return Err("Default cache time cannot be longer than the maximum".into());
    }

    if settings.low_watermark_pct >= settings.high_watermark_pct {
        return Err("Low watermark must be lower than the high watermark".into());
    }

    let storage_mb = if settings.disk_mb > 0 {
        settings.disk_mb
    } else {
        settings.ram_mb
    };

    if settings.max_object_mb > storage_mb {
        return Err(format!(
            "Largest cached file cannot be bigger than the cache itself ({} MB)",
            storage_mb
        ));
    }

    settings.cache_dir = normalize_dir("Cache folder", &settings.cache_dir)?;
    settings.ca_dir = normalize_dir("Certificate folder", &settings.ca_dir)?;

    if folders_overlap(&settings.cache_dir, &settings.ca_dir) {
        return Err(
            "The certificate folder and the cache folder must be separate and not inside each other"
                .into(),
        );
    }

    Ok(settings)
}

fn clean_comment(comment: &mut Option<String>) -> Result<(), String> {
    validate_comment(comment)?;

    if comment.as_deref().map(str::trim) == Some("") {
        *comment = None;
    }

    Ok(())
}

pub fn clean_rule(mut rule: CacheRule) -> Result<CacheRule, String> {
    clean_comment(&mut rule.comment)?;

    check_range("Rule priority", rule.priority, MIN_PRIORITY, MAX_PRIORITY)?;

    let kind = normalize_rule_kind(&rule.match_kind)
        .ok_or("Rule type must be 'domain', 'content_type', 'extension' or 'cidr'")?;

    rule.match_value = match kind {
        "domain" => normalize_domain(&rule.match_value)
            .ok_or("Domain must be a full name such as example.com")?,
        "content_type" => normalize_content_type(&rule.match_value)
            .ok_or("Content type must look like image/png or image/*")?,
        "extension" => normalize_extension(&rule.match_value)
            .ok_or("File extension must be letters and numbers only, such as mp4")?,
        _ => normalize_cidr(&rule.match_value)
            .ok_or("Network must be an IP address or CIDR such as 10.0.0.0/24")?,
    };

    rule.match_kind = kind.to_string();

    let action = normalize_rule_action(&rule.action)
        .ok_or("Rule action must be 'cache', 'never' or 'pin'")?;

    let class = normalize_rule_class(&rule.class)
        .ok_or("Rule class must be 'high', 'normal' or 'low'")?;

    if let Some(ttl) = rule.ttl_secs {
        check_range("Rule cache time (seconds)", ttl, 0, MAX_MAX_TTL_SECS)?;
    }

    if let Some(size) = rule.max_object_mb {
        check_range("Rule largest file (MB)", size, MIN_OBJECT_MB, MAX_OBJECT_MB)?;
    }

    match action {
        "never" => {
            rule.class = "normal".to_string();
            rule.ttl_secs = None;
            rule.max_object_mb = None;
        }
        "pin" => {
            rule.class = "high".to_string();
        }
        _ => {
            rule.class = class.to_string();
        }
    }

    rule.action = action.to_string();

    Ok(rule)
}

pub fn clean_exception(mut exception: CacheException) -> Result<CacheException, String> {
    clean_comment(&mut exception.comment)?;

    let kind = normalize_exception_kind(&exception.kind)
        .ok_or("Exception type must be 'domain' or 'cidr'")?;

    exception.value = match kind {
        "domain" => normalize_domain(&exception.value)
            .ok_or("Domain must be a full name such as example.com")?,
        _ => normalize_cidr(&exception.value)
            .ok_or("Network must be an IP address or CIDR such as 10.0.0.0/24")?,
    };

    exception.kind = kind.to_string();

    Ok(exception)
}

pub fn clean_bypass(mut entry: TlsBypass) -> Result<TlsBypass, String> {
    clean_comment(&mut entry.comment)?;

    entry.domain = normalize_domain(&entry.domain)
        .ok_or("Domain must be a full name such as example.com")?;

    entry.builtin = false;

    Ok(entry)
}

pub fn valid_day(day: &str) -> bool {
    let bytes = day.as_bytes();

    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }

    let digits_ok = bytes
        .iter()
        .enumerate()
        .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());

    if !digits_ok {
        return false;
    }

    let month: u32 = day[5..7].parse().unwrap_or(0);
    let date: u32 = day[8..10].parse().unwrap_or(0);

    (1..=12).contains(&month) && (1..=31).contains(&date)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> CacheSettings {
        serde_json::from_str("{}").unwrap()
    }

    fn rule(kind: &str, value: &str) -> CacheRule {
        CacheRule {
            id: None,
            priority: 100,
            enabled: true,
            match_kind: kind.into(),
            match_value: value.into(),
            action: "cache".into(),
            class: "normal".into(),
            ttl_secs: None,
            max_object_mb: None,
            comment: None,
        }
    }

    #[test]
    fn json_defaults_are_safe_and_off() {
        let s = defaults();

        assert!(!s.enabled);
        assert!(!s.https_enabled);
        assert_eq!((s.http_port, s.https_port), (3130, 3131));
        assert_eq!((s.ram_mb, s.disk_mb, s.max_object_mb), (128, 2048, 64));
        assert_eq!((s.default_ttl_secs, s.max_ttl_secs), (300, 86_400));
        assert_eq!((s.high_watermark_pct, s.low_watermark_pct), (95, 90));
        assert_eq!((s.unused_days, s.one_hit_minutes), (7, 60));
        assert_eq!((s.min_free_disk_pct, s.stale_grace_secs), (10, 3600));
        assert_eq!(s.max_connections, 1000);
        assert!(s.scan_with_av);
        assert_eq!(s.av_recheck, "on_hit");
        assert!(!s.clear_on_disable);
        assert_eq!(s.cache_dir, "/var/cache/iqsoft-proxy");
        assert_eq!(s.ca_dir, "/var/lib/iqsoft-firewall/webcache-ca");
    }

    #[test]
    fn default_settings_pass_cleaning_unchanged() {
        assert_eq!(clean_settings(defaults()).unwrap(), defaults());
    }

    #[test]
    fn settings_reject_out_of_range_values() {
        let cases: Vec<Box<dyn Fn(&mut CacheSettings)>> = vec![
            Box::new(|s| s.http_port = 80),
            Box::new(|s| s.https_port = 70_000),
            Box::new(|s| s.ram_mb = 8),
            Box::new(|s| s.ram_mb = 70_000),
            Box::new(|s| s.disk_mb = -1),
            Box::new(|s| s.max_object_mb = 0),
            Box::new(|s| s.default_ttl_secs = 700_000),
            Box::new(|s| s.max_ttl_secs = 10),
            Box::new(|s| s.high_watermark_pct = 101),
            Box::new(|s| s.low_watermark_pct = 49),
            Box::new(|s| s.unused_days = 0),
            Box::new(|s| s.one_hit_minutes = 1500),
            Box::new(|s| s.min_free_disk_pct = 0),
            Box::new(|s| s.stale_grace_secs = -1),
            Box::new(|s| s.max_connections = 4),
            Box::new(|s| s.av_recheck = "sometimes".into()),
        ];

        for change in cases {
            let mut s = defaults();
            change(&mut s);
            assert!(clean_settings(s).is_err());
        }
    }

    #[test]
    fn settings_that_must_agree_are_checked() {
        let mut s = defaults();
        s.https_port = s.http_port;
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.default_ttl_secs = 5000;
        s.max_ttl_secs = 100;
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.low_watermark_pct = 95;
        s.high_watermark_pct = 95;
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.disk_mb = 32;
        s.max_object_mb = 64;
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.disk_mb = 0;
        s.ram_mb = 32;
        s.max_object_mb = 64;
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.disk_mb = 0;
        s.ram_mb = 256;
        s.max_object_mb = 64;
        assert!(clean_settings(s).is_ok());
    }

    #[test]
    fn values_are_normalized() {
        let mut s = defaults();
        s.av_recheck = " Background ".into();
        s.cache_dir = " /data/webcache/ ".into();
        s.ca_dir = "/data/webcache-ca".into();

        let cleaned = clean_settings(s).unwrap();

        assert_eq!(cleaned.av_recheck, "background");
        assert_eq!(cleaned.cache_dir, "/data/webcache");
    }

    #[test]
    fn folders_must_be_safe_separate_and_not_system_folders() {
        assert!(normalize_dir("x", "/data/cache").is_ok());
        assert!(normalize_dir("x", "cache").is_err());
        assert!(normalize_dir("x", "").is_err());
        assert!(normalize_dir("x", "/").is_err());
        assert!(normalize_dir("x", "/etc").is_err());
        assert!(normalize_dir("x", "/etc/").is_err());
        assert!(normalize_dir("x", "/var").is_err());
        assert!(normalize_dir("x", "/a/../b").is_err());
        assert!(normalize_dir("x", "/a//b").is_err());
        assert!(normalize_dir("x", "/a/./b").is_err());
        assert!(normalize_dir("x", "/a b").is_err());
        assert!(normalize_dir("x", "/a;b").is_err());
        assert!(normalize_dir("x", &format!("/{}", "a".repeat(200))).is_err());

        let mut s = defaults();
        s.ca_dir = s.cache_dir.clone();
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.ca_dir = "/var/cache/iqsoft-proxy/ca".into();
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.cache_dir = "/var/lib/iqsoft-firewall/webcache-ca/objects".into();
        assert!(clean_settings(s).is_err());

        let mut s = defaults();
        s.cache_dir = "/var/cache/iqsoft-proxy2".into();
        s.ca_dir = "/var/cache/iqsoft-proxy".into();
        assert!(clean_settings(s).is_ok());
    }

    #[test]
    fn rule_values_are_normalized_per_kind() {
        assert_eq!(
            clean_rule(rule("domain", " *.Updates.Example.COM ")).unwrap().match_value,
            "updates.example.com"
        );
        assert_eq!(
            clean_rule(rule("content_type", " Image/* ")).unwrap().match_value,
            "image/*"
        );
        assert_eq!(
            clean_rule(rule("extension", " .MP4 ")).unwrap().match_value,
            "mp4"
        );
        assert_eq!(
            clean_rule(rule("cidr", "192.168.10.77/24")).unwrap().match_value,
            "192.168.10.0/24"
        );
        assert_eq!(clean_rule(rule("Domain", "a.example.com")).unwrap().match_kind, "domain");
    }

    #[test]
    fn rules_reject_bad_values() {
        for (kind, value) in [
            ("regex", "abc"),
            ("domain", "nodots"),
            ("domain", "a b.com"),
            ("content_type", "image"),
            ("content_type", "*/*"),
            ("content_type", "image/png; charset=x"),
            ("content_type", "/png"),
            ("extension", ""),
            ("extension", "tar.gz"),
            ("extension", "a".repeat(17).as_str()),
            ("cidr", "10.0.0.0/33"),
            ("cidr", "not-an-ip"),
        ] {
            assert!(clean_rule(rule(kind, value)).is_err(), "{} {}", kind, value);
        }

        let mut r = rule("domain", "a.example.com");
        r.priority = 0;
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.priority = 10_001;
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.action = "block".into();
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.class = "urgent".into();
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.ttl_secs = Some(99_999_999);
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.max_object_mb = Some(0);
        assert!(clean_rule(r).is_err());

        let mut r = rule("domain", "a.example.com");
        r.comment = Some("bad\ncomment".into());
        assert!(clean_rule(r).is_err());
    }

    #[test]
    fn never_rules_drop_cache_options_and_pin_rules_are_high_priority_class() {
        let mut r = rule("extension", "php");
        r.action = "never".into();
        r.class = "high".into();
        r.ttl_secs = Some(500);
        r.max_object_mb = Some(10);
        let cleaned = clean_rule(r).unwrap();
        assert_eq!(cleaned.class, "normal");
        assert_eq!(cleaned.ttl_secs, None);
        assert_eq!(cleaned.max_object_mb, None);

        let mut r = rule("domain", "windowsupdate.com");
        r.action = "PIN".into();
        r.class = "low".into();
        r.ttl_secs = Some(604_800);
        let cleaned = clean_rule(r).unwrap();
        assert_eq!(cleaned.action, "pin");
        assert_eq!(cleaned.class, "high");
        assert_eq!(cleaned.ttl_secs, Some(604_800));

        let mut r = rule("domain", "cdn.example.com");
        r.class = " LOW ".into();
        assert_eq!(clean_rule(r).unwrap().class, "low");
    }

    #[test]
    fn blank_comments_become_none() {
        let mut r = rule("domain", "a.example.com");
        r.comment = Some("   ".into());
        assert_eq!(clean_rule(r).unwrap().comment, None);
    }

    #[test]
    fn exceptions_and_bypass_domains_are_cleaned() {
        let e = clean_exception(CacheException {
            id: None,
            kind: "Domain".into(),
            value: "*.Login.Example.com".into(),
            comment: Some("".into()),
        })
        .unwrap();
        assert_eq!((e.kind.as_str(), e.value.as_str()), ("domain", "login.example.com"));
        assert_eq!(e.comment, None);

        let e = clean_exception(CacheException {
            id: None,
            kind: "cidr".into(),
            value: "10.1.2.3/16".into(),
            comment: None,
        })
        .unwrap();
        assert_eq!(e.value, "10.1.0.0/16");

        assert!(clean_exception(CacheException {
            id: None,
            kind: "mac".into(),
            value: "aa:bb".into(),
            comment: None,
        })
        .is_err());

        let b = clean_bypass(TlsBypass {
            id: None,
            domain: " MyBank.Example.com ".into(),
            builtin: true,
            comment: None,
        })
        .unwrap();
        assert_eq!(b.domain, "mybank.example.com");
        assert!(!b.builtin);

        assert!(clean_bypass(TlsBypass {
            id: None,
            domain: "nodots".into(),
            builtin: false,
            comment: None,
        })
        .is_err());
    }

    #[test]
    fn days_must_look_like_real_dates() {
        assert!(valid_day("2026-12-14"));
        assert!(valid_day("2026-01-31"));
        assert!(!valid_day("2026-13-01"));
        assert!(!valid_day("2026-00-10"));
        assert!(!valid_day("2026-12-32"));
        assert!(!valid_day("2026-12-00"));
        assert!(!valid_day("14-12-2026"));
        assert!(!valid_day("2026/12/14"));
        assert!(!valid_day("2026-12-1x"));
        assert!(!valid_day(""));
        assert!(!valid_day("2026-12-14 "));
    }

    #[test]
    fn content_types_accept_wildcards_only_on_the_subtype() {
        assert_eq!(normalize_content_type("video/mp4").as_deref(), Some("video/mp4"));
        assert_eq!(
            normalize_content_type("application/vnd.ms-cab-compressed").as_deref(),
            Some("application/vnd.ms-cab-compressed")
        );
        assert_eq!(
            normalize_content_type("image/svg+xml").as_deref(),
            Some("image/svg+xml")
        );
        assert_eq!(normalize_content_type("image/*").as_deref(), Some("image/*"));
        assert_eq!(normalize_content_type("*/png"), None);
        assert_eq!(normalize_content_type("image/png/extra"), None);
    }
}
