use crate::dhcp::generator::LEASE_FILE_PATH;
use crate::models::dhcp::DhcpLease;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct DhcpLeases;

impl DhcpLeases {
    pub fn read() -> Result<Vec<DhcpLease>, String> {
        match fs::read_to_string(LEASE_FILE_PATH) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("Failed to read {}: {}", LEASE_FILE_PATH, e)),
        }
    }

    pub fn parse(content: &str) -> Vec<DhcpLease> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self::parse_at(content, now)
    }

    /// Kea appends a new line every time a lease changes, so the last line for an
    /// address is the current one. Only leases that are still valid are returned.
    /// Columns: address,hwaddr,client_id,valid_lifetime,expire,subnet_id,
    /// fqdn_fwd,fqdn_rev,hostname,state,...
    pub fn parse_at(content: &str, now: i64) -> Vec<DhcpLease> {
        let mut latest: HashMap<&str, (usize, Vec<&str>)> = HashMap::new();

        for (index, line) in content.lines().enumerate() {
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() < 10 || fields[0] == "address" {
                continue;
            }
            latest.insert(fields[0], (index, fields));
        }

        let mut ordered: Vec<(usize, Vec<&str>)> = latest.into_values().collect();
        ordered.sort_by_key(|(index, _)| *index);

        let mut leases = Vec::new();

        for (_, fields) in ordered {
            let expires = match fields[4].trim().parse::<i64>() {
                Ok(v) => v,
                Err(_) => continue,
            };
            if fields[9].trim() != "0" || expires <= now {
                continue;
            }

            // Clients may send a full name such as "laptop.lan."; keep the host part.
            let host = fields[8]
                .trim()
                .trim_end_matches('.')
                .split('.')
                .next()
                .unwrap_or("")
                .to_string();

            leases.push(DhcpLease {
                expires,
                mac: fields[1].to_string(),
                ip: fields[0].to_string(),
                hostname: if host.is_empty() { None } else { Some(host) },
            });
        }

        leases
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n";

    #[test]
    fn keeps_only_the_latest_valid_lease_per_address() {
        let content = format!(
            "{}192.168.1.100,aa:bb:cc:dd:ee:01,,3600,1000,1,0,0,old,0,,0\n\
             192.168.1.100,aa:bb:cc:dd:ee:01,,3600,5000,1,0,0,laptop.lan.,0,,0\n\
             192.168.1.101,aa:bb:cc:dd:ee:02,,3600,5000,1,0,0,,0,,0\n\
             192.168.1.102,aa:bb:cc:dd:ee:03,,3600,900,1,0,0,gone,0,,0\n\
             192.168.1.103,aa:bb:cc:dd:ee:04,,3600,5000,1,0,0,bad,1,,0\n",
            HEADER
        );
        let leases = DhcpLeases::parse_at(&content, 2000);
        assert_eq!(leases.len(), 2);
        assert_eq!(leases[0].ip, "192.168.1.100");
        assert_eq!(leases[0].hostname.as_deref(), Some("laptop"));
        assert_eq!(leases[0].expires, 5000);
        assert_eq!(leases[1].hostname, None);
    }

    #[test]
    fn empty_or_header_only_file_has_no_leases() {
        assert!(DhcpLeases::parse_at("", 0).is_empty());
        assert!(DhcpLeases::parse_at(HEADER, 0).is_empty());
    }
}
