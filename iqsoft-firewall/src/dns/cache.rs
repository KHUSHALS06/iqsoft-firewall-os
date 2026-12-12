use crate::dns::generator::{UNBOUND_CONF_PATH, UNBOUND_CONTROL_SOCKET};
use serde::Serialize;
use std::collections::HashMap;
use tokio::process::Command;

#[derive(Debug, Serialize, Default, PartialEq)]
pub struct CacheStats {
    pub queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub prefetched: u64,
    pub expired_served: u64,
    /// Share of queries answered from the cache, 0 to 100.
    pub hit_ratio: f64,
    pub cached_messages: u64,
    pub cached_rrsets: u64,
    pub cache_memory_bytes: u64,
}

pub struct DnsCache;

impl DnsCache {
    pub async fn stats() -> Result<CacheStats, String> {
        let text = Self::control(&["stats_noreset"]).await?;
        Ok(Self::parse_stats(&text))
    }

    pub async fn flush() -> Result<String, String> {
        Self::control(&["flush_zone", "."]).await?;
        Ok("DNS cache cleared".into())
    }

    pub fn parse_stats(text: &str) -> CacheStats {
        let map: HashMap<&str, &str> = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .collect();
        let num = |k: &str| -> u64 {
            map.get(k)
                .and_then(|v| v.trim().parse::<f64>().ok())
                .map(|v| v as u64)
                .unwrap_or(0)
        };

        let queries = num("total.num.queries");
        let hits = num("total.num.cachehits");
        let ratio = if queries > 0 {
            ((hits as f64 / queries as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        CacheStats {
            queries,
            cache_hits: hits,
            cache_misses: num("total.num.cachemiss"),
            prefetched: num("total.num.prefetch"),
            expired_served: num("total.num.expired"),
            hit_ratio: ratio,
            cached_messages: num("msg.cache.count"),
            cached_rrsets: num("rrset.cache.count"),
            cache_memory_bytes: num("mem.cache.message") + num("mem.cache.rrset"),
        }
    }

    async fn control(args: &[&str]) -> Result<String, String> {
        let output = Command::new("unbound-control")
            .arg("-c")
            .arg(UNBOUND_CONF_PATH)
            .arg("-s")
            .arg(UNBOUND_CONTROL_SOCKET)
            .args(args)
            .output()
            .await
            .map_err(|e| format!("Could not run unbound-control: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "The DNS server is not running".to_string()
            } else {
                err
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unbound_stats() {
        let s = DnsCache::parse_stats(
            "total.num.queries=200\ntotal.num.cachehits=150\ntotal.num.cachemiss=50\n\
             total.num.prefetch=3\ntotal.num.expired=1\nmsg.cache.count=40\n\
             rrset.cache.count=80\nmem.cache.message=1000\nmem.cache.rrset=2000\n",
        );
        assert_eq!(s.queries, 200);
        assert_eq!(s.hit_ratio, 75.0);
        assert_eq!(s.cache_memory_bytes, 3000);
    }

    #[test]
    fn no_queries_means_zero_ratio() {
        assert_eq!(DnsCache::parse_stats("").hit_ratio, 0.0);
    }
}
