use serde::{Deserialize, Serialize};

fn default_cache_size_mb() -> u32 {
    32
}
fn default_cache_min_ttl() -> u32 {
    60
}
fn default_cache_max_ttl() -> u32 {
    86_400
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen_interfaces: Vec<String>,
    pub upstream_servers: Vec<String>,
    pub local_domain: Option<String>,
    pub use_dhcp_hostnames: bool,
    #[serde(default = "default_true")]
    pub cache_enabled: bool,
    /// Total memory Unbound may use for its answer cache, in MB.
    #[serde(default = "default_cache_size_mb")]
    pub cache_size_mb: u32,
    /// Answers are never cached for less than this many seconds.
    #[serde(default = "default_cache_min_ttl")]
    pub cache_min_ttl: u32,
    /// Answers are never cached for longer than this many seconds.
    #[serde(default = "default_cache_max_ttl")]
    pub cache_max_ttl: u32,
    /// Refresh popular names shortly before they expire so clients never wait.
    #[serde(default = "default_true")]
    pub prefetch: bool,
    /// Keep answering from an expired entry while the upstream is slow or down.
    #[serde(default = "default_true")]
    pub serve_stale: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DnsStaticRecord {
    pub id: Option<i64>,
    pub hostname: String,
    pub ip: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DnsSnapshot {
    pub config: DnsConfig,
    pub records: Vec<DnsStaticRecord>,
}
