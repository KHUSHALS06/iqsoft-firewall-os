use crate::models::dhcp::{DhcpConfig, DhcpReservation};
use crate::services::dhcp_service::DhcpService;
use ipnet::Ipv4Net;
use serde_json::{json, Value};

/// Where Kea keeps its leases (a CSV file it appends to). Kea only accepts lease
/// files inside its own data directory, so this stays under /var/lib/kea.
pub const LEASE_FILE_PATH: &str = "/var/lib/kea/kea-leases4.csv";

/// Marker on the first line of the file written while DHCP is switched off.
pub const DISABLED_MARKER: &str = "# iqsoft-disabled";

pub struct DhcpGenerator;

impl DhcpGenerator {
    pub fn render(
        config: &DhcpConfig,
        reservations: &[DhcpReservation],
    ) -> Result<String, String> {
        if !config.enabled {
            return Ok(format!(
                "{}\n{{ \"Dhcp4\": {{ \"interfaces-config\": {{ \"interfaces\": [] }}, \"subnet4\": [] }} }}\n",
                DISABLED_MARKER
            ));
        }

        DhcpService::validate_config(config)?;

        let subnet: Ipv4Net = config
            .subnet
            .trim()
            .parse()
            .map_err(|_| format!("Invalid subnet: '{}'", config.subnet))?;

        let mut options: Vec<Value> = Vec::new();

        if let Some(gateway) = &config.gateway {
            if !gateway.trim().is_empty() {
                options.push(json!({ "name": "routers", "data": gateway.trim() }));
            }
        }

        let dns: Vec<&str> = config.dns_servers.iter().map(|d| d.trim()).collect();
        options.push(json!({ "name": "domain-name-servers", "data": dns.join(", ") }));

        if let Some(domain) = &config.domain {
            if !domain.trim().is_empty() {
                options.push(json!({ "name": "domain-name", "data": domain.trim() }));
            }
        }

        let mut hosts: Vec<Value> = Vec::new();

        for reservation in reservations {
            if let Err(e) = DhcpService::validate_reservation(reservation, config) {
                eprintln!(
                    "WARNING: skipping DHCP reservation {} ({}) — {}",
                    reservation.mac, reservation.ip, e
                );
                continue;
            }

            let mac = match DhcpService::normalize_mac(&reservation.mac) {
                Ok(mac) => mac,
                Err(_) => continue,
            };

            let mut host = json!({
                "hw-address": mac,
                "ip-address": reservation.ip.trim(),
            });

            if let Some(hostname) = &reservation.hostname {
                if !hostname.trim().is_empty() {
                    host["hostname"] = json!(hostname.trim());
                }
            }

            hosts.push(host);
        }

        let doc = json!({
            "Dhcp4": {
                "interfaces-config": {
                    "interfaces": [config.interface_name.trim()]
                },
                "lease-database": {
                    "type": "memfile",
                    "persist": true,
                    "name": LEASE_FILE_PATH,
                    "lfc-interval": 3600
                },
                "authoritative": true,
                "valid-lifetime": config.lease_time_seconds,
                "subnet4": [{
                    "id": 1,
                    "subnet": subnet.trunc().to_string(),
                    "interface": config.interface_name.trim(),
                    "pools": [{
                        "pool": format!("{} - {}", config.range_start.trim(), config.range_end.trim())
                    }],
                    "option-data": options,
                    "reservations": hosts
                }],
                "loggers": [{
                    "name": "kea-dhcp4",
                    "output_options": [{ "output": "stdout" }],
                    "severity": "INFO"
                }]
            }
        });

        serde_json::to_string_pretty(&doc)
            .map(|s| s + "\n")
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DhcpConfig {
        DhcpConfig {
            enabled: true,
            interface_name: "eth3".into(),
            subnet: "192.168.1.0/24".into(),
            range_start: "192.168.1.100".into(),
            range_end: "192.168.1.200".into(),
            gateway: Some("192.168.1.6".into()),
            dns_servers: vec!["192.168.1.6".into()],
            lease_time_seconds: 86_400,
            domain: Some("lan".into()),
        }
    }

    #[test]
    fn disabled_writes_an_empty_server() {
        let mut c = config();
        c.enabled = false;
        let out = DhcpGenerator::render(&c, &[]).unwrap();
        assert!(out.starts_with(DISABLED_MARKER));
        assert!(out.contains("\"subnet4\": []"));
    }

    #[test]
    fn renders_pool_options_and_reservations() {
        let res = vec![DhcpReservation {
            id: Some(1),
            mac: "AA-BB-CC-DD-EE-01".into(),
            ip: "192.168.1.50".into(),
            hostname: Some("printer".into()),
        }];
        let out = DhcpGenerator::render(&config(), &res).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        let s = &v["Dhcp4"]["subnet4"][0];
        assert_eq!(v["Dhcp4"]["interfaces-config"]["interfaces"][0], "eth3");
        assert_eq!(s["subnet"], "192.168.1.0/24");
        assert_eq!(s["pools"][0]["pool"], "192.168.1.100 - 192.168.1.200");
        assert_eq!(v["Dhcp4"]["valid-lifetime"], 86_400);
        assert_eq!(s["option-data"][0]["name"], "routers");
        assert_eq!(s["option-data"][1]["data"], "192.168.1.6");
        assert_eq!(s["option-data"][2]["name"], "domain-name");
        assert_eq!(s["reservations"][0]["ip-address"], "192.168.1.50");
        assert_eq!(s["reservations"][0]["hostname"], "printer");
    }

    #[test]
    fn reservation_outside_the_subnet_is_skipped() {
        let res = vec![DhcpReservation {
            id: None,
            mac: "aa:bb:cc:dd:ee:02".into(),
            ip: "10.9.9.9".into(),
            hostname: None,
        }];
        let out = DhcpGenerator::render(&config(), &res).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["Dhcp4"]["subnet4"][0]["reservations"].as_array().unwrap().len(), 0);
    }
}
