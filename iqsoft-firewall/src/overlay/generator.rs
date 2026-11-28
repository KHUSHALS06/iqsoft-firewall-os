use crate::models::overlay::{
    tunnel_connection_name, tunnel_if_id, tunnel_interface, OverlaySettings, OverlayTunnel,
    ESP_PROPOSAL, IKE_PROPOSAL, INTERFACE_PREFIX, MAX_ADVERTISED_NETWORKS, MAX_TUNNELS,
};
use crate::models::sdwan::SdwanLink;
use crate::repository::overlay_repository::OverlayRepository;
use crate::repository::sdwan_repository::SdwanRepository;
use ipnet::Ipv4Net;
use sqlx::SqlitePool;
use std::{collections::BTreeSet, net::Ipv4Addr, str::FromStr};

pub const ROUTE_PROTOCOL: u8 = 252;

const MAX_INTERFACE_LEN: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Certificate,
    PrivateKey,
    CaCertificate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredFile {
    pub kind: FileKind,
    pub name: String,
    pub tunnel: String,
}

#[derive(Debug, Clone)]
pub struct OverlayInput {
    pub settings: OverlaySettings,
    pub tunnels: Vec<OverlayTunnel>,
    pub links: Vec<SdwanLink>,
}

struct Prepared<'a> {
    id: i64,
    tunnel: &'a OverlayTunnel,
    link: &'a SdwanLink,
    remote: Ipv4Addr,
    inner: Ipv4Net,
    peer_route: String,
}

pub fn is_overlay_interface(name: &str) -> bool {
    match name.strip_prefix(INTERFACE_PREFIX) {
        Some(rest) => {
            !rest.is_empty()
                && name.len() <= MAX_INTERFACE_LEN
                && rest.chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_graphic() && !"\"'\\#{}=;".contains(c))
}

fn safe_psk(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| (c == ' ' || c.is_ascii_graphic()) && c != '"' && c != '\\')
}

fn safe_file(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn safe_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_INTERFACE_LEN
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn prepare_one<'a>(
    input: &'a OverlayInput,
    tunnel: &'a OverlayTunnel,
) -> Result<Prepared<'a>, String> {
    let id = match tunnel.id {
        Some(id) if id > 0 && is_overlay_interface(&tunnel_interface(id)) => id,
        _ => return Err("the tunnel has no usable id".to_string()),
    };

    let link = input
        .links
        .iter()
        .find(|l| l.id == Some(tunnel.link_id))
        .ok_or_else(|| format!("WAN link {} does not exist", tunnel.link_id))?;

    if !safe_interface(&link.interface_name) {
        return Err(format!(
            "WAN interface '{}' is not usable",
            link.interface_name
        ));
    }

    let remote = Ipv4Addr::from_str(tunnel.remote_address.trim())
        .map_err(|_| format!("remote address '{}' is not valid", tunnel.remote_address))?;

    let inner = Ipv4Net::from_str(tunnel.inner_local.trim())
        .map_err(|_| format!("tunnel address '{}' is not valid", tunnel.inner_local))?;

    Ipv4Addr::from_str(tunnel.inner_remote.trim())
        .map_err(|_| format!("tunnel peer address '{}' is not valid", tunnel.inner_remote))?;

    let gateway = match link.gateway.as_deref().map(str::trim) {
        Some(g) if !g.is_empty() => Some(
            Ipv4Addr::from_str(g)
                .map_err(|_| format!("the gateway '{}' of the WAN link is not valid", g))?,
        ),
        _ => None,
    };

    match tunnel.auth_method.as_str() {
        "psk" => {
            let usable = tunnel.psk.as_deref().map(safe_psk).unwrap_or(false);

            if !usable {
                return Err("the pre-shared key is missing or not usable".to_string());
            }
        }
        "cert" => {
            let files = [
                (&tunnel.local_cert, "certificate"),
                (&tunnel.local_key, "private key"),
                (&tunnel.remote_ca, "CA certificate"),
            ];

            for (value, label) in files {
                if !value.as_deref().map(safe_file).unwrap_or(false) {
                    return Err(format!("the {} file name is missing or not usable", label));
                }
            }
        }
        other => return Err(format!("unknown authentication method '{}'", other)),
    }

    for (value, label) in [(&tunnel.local_id, "local"), (&tunnel.remote_id, "remote")] {
        if let Some(value) = value {
            if !safe_id(value) {
                return Err(format!("the {} ID is not usable", label));
            }
        }
    }

    if tunnel.local_id.is_none() && !safe_id(&input.settings.site_name) {
        return Err("the site name cannot be used as the local ID".to_string());
    }

    let peer_route = match gateway {
        Some(gateway) => format!(
            "route replace {}/32 via {} dev {} proto {}",
            remote, gateway, link.interface_name, ROUTE_PROTOCOL
        ),
        None => format!(
            "route replace {}/32 dev {} proto {}",
            remote, link.interface_name, ROUTE_PROTOCOL
        ),
    };

    Ok(Prepared {
        id,
        tunnel,
        link,
        remote,
        inner,
        peer_route,
    })
}

fn prepare(input: &OverlayInput) -> Vec<Prepared<'_>> {
    if !input.settings.enabled {
        return Vec::new();
    }

    let mut tunnels: Vec<&OverlayTunnel> = input
        .tunnels
        .iter()
        .filter(|t| t.enabled && t.id.is_some())
        .collect();

    tunnels.sort_by_key(|t| t.id);

    let mut prepared = Vec::new();

    for tunnel in tunnels {
        if prepared.len() >= MAX_TUNNELS {
            break;
        }

        match prepare_one(input, tunnel) {
            Ok(item) => prepared.push(item),
            Err(reason) => {
                eprintln!(
                    "WARNING: overlay tunnel '{}' skipped: {}",
                    tunnel.name, reason
                );
            }
        }
    }

    prepared
}

fn local_id_of(settings: &OverlaySettings, tunnel: &OverlayTunnel) -> String {
    tunnel
        .local_id
        .clone()
        .unwrap_or_else(|| settings.site_name.clone())
}

fn remote_id_of(tunnel: &OverlayTunnel, remote: Ipv4Addr) -> String {
    tunnel
        .remote_id
        .clone()
        .unwrap_or_else(|| remote.to_string())
}

pub struct OverlayGenerator;

impl OverlayGenerator {
    pub async fn load_input(pool: &SqlitePool) -> Result<OverlayInput, String> {
        let settings = OverlayRepository::get_settings(pool)
            .await
            .map_err(|e| e.to_string())?;

        let tunnels = OverlayRepository::list_tunnels(pool)
            .await
            .map_err(|e| e.to_string())?;

        let links = SdwanRepository::list_links(pool)
            .await
            .map_err(|e| e.to_string())?;

        Ok(OverlayInput {
            settings,
            tunnels,
            links,
        })
    }

    pub fn active_tunnels(input: &OverlayInput) -> Vec<&OverlayTunnel> {
        prepare(input).into_iter().map(|p| p.tunnel).collect()
    }

    pub fn link_interfaces(input: &OverlayInput) -> Vec<String> {
        let names: BTreeSet<String> = prepare(input)
            .into_iter()
            .map(|p| p.link.interface_name.clone())
            .collect();

        names.into_iter().collect()
    }

    pub fn required_files(input: &OverlayInput) -> Vec<RequiredFile> {
        let mut files = Vec::new();

        for p in prepare(input) {
            if p.tunnel.auth_method != "cert" {
                continue;
            }

            let entries = [
                (FileKind::Certificate, &p.tunnel.local_cert),
                (FileKind::PrivateKey, &p.tunnel.local_key),
                (FileKind::CaCertificate, &p.tunnel.remote_ca),
            ];

            for (kind, name) in entries {
                if let Some(name) = name {
                    files.push(RequiredFile {
                        kind,
                        name: name.clone(),
                        tunnel: p.tunnel.name.clone(),
                    });
                }
            }
        }

        files
    }

    pub fn render_charon_conf() -> String {
        let mut out = String::new();

        out.push_str("# Generated by IQSOFT Firewall. Changes made here are overwritten by the next commit.\n");
        out.push_str("charon {\n");
        out.push_str("    install_routes = no\n");
        out.push_str("    make_before_break = yes\n");
        out.push_str("}\n");

        out
    }

    pub fn render_swanctl(input: &OverlayInput) -> String {
        let prepared = prepare(input);
        let mut out = String::new();

        out.push_str("# Generated by IQSOFT Firewall. Changes made here are overwritten by the next commit.\n");

        if prepared.is_empty() {
            return out;
        }

        out.push_str("connections {\n");

        for p in &prepared {
            let t = p.tunnel;
            let name = tunnel_connection_name(p.id);
            let if_id = tunnel_if_id(p.id);

            out.push_str(&format!("    {} {{\n", name));
            out.push_str("        version = 2\n");
            out.push_str(&format!("        remote_addrs = {}\n", p.remote));
            out.push_str(&format!("        proposals = {}\n", IKE_PROPOSAL));
            out.push_str("        mobike = no\n");
            out.push_str("        fragmentation = yes\n");
            out.push_str("        keyingtries = 0\n");
            out.push_str(&format!("        dpd_delay = {}s\n", t.dpd_delay_secs));
            out.push_str(&format!("        if_id_in = {}\n", if_id));
            out.push_str(&format!("        if_id_out = {}\n", if_id));

            out.push_str("        local {\n");
            if t.auth_method == "cert" {
                out.push_str("            auth = pubkey\n");
                out.push_str(&format!(
                    "            certs = {}\n",
                    t.local_cert.as_deref().unwrap_or("")
                ));
                if let Some(id) = &t.local_id {
                    out.push_str(&format!("            id = {}\n", id));
                }
            } else {
                out.push_str("            auth = psk\n");
                out.push_str(&format!(
                    "            id = {}\n",
                    local_id_of(&input.settings, t)
                ));
            }
            out.push_str("        }\n");

            out.push_str("        remote {\n");
            if t.auth_method == "cert" {
                out.push_str("            auth = pubkey\n");
                out.push_str(&format!(
                    "            cacerts = {}\n",
                    t.remote_ca.as_deref().unwrap_or("")
                ));
                if let Some(id) = &t.remote_id {
                    out.push_str(&format!("            id = {}\n", id));
                }
            } else {
                out.push_str("            auth = psk\n");
                out.push_str(&format!(
                    "            id = {}\n",
                    remote_id_of(t, p.remote)
                ));
            }
            out.push_str("        }\n");

            out.push_str("        children {\n");
            out.push_str(&format!("            {} {{\n", name));
            out.push_str("                local_ts = 0.0.0.0/0\n");
            out.push_str("                remote_ts = 0.0.0.0/0\n");
            out.push_str("                mode = tunnel\n");
            out.push_str(&format!("                esp_proposals = {}\n", ESP_PROPOSAL));
            out.push_str(&format!("                if_id_in = {}\n", if_id));
            out.push_str(&format!("                if_id_out = {}\n", if_id));
            if t.initiate {
                out.push_str("                start_action = start\n");
                out.push_str("                dpd_action = restart\n");
            } else {
                out.push_str("                start_action = none\n");
                out.push_str("                dpd_action = clear\n");
            }
            out.push_str("            }\n");
            out.push_str("        }\n");
            out.push_str("    }\n");
        }

        out.push_str("}\n");

        let psk_tunnels: Vec<&Prepared> = prepared
            .iter()
            .filter(|p| p.tunnel.auth_method == "psk")
            .collect();

        if !psk_tunnels.is_empty() {
            out.push_str("secrets {\n");

            for p in psk_tunnels {
                let t = p.tunnel;

                out.push_str(&format!("    ike-{} {{\n", tunnel_connection_name(p.id)));
                out.push_str(&format!(
                    "        id-local = {}\n",
                    local_id_of(&input.settings, t)
                ));
                out.push_str(&format!(
                    "        id-remote = {}\n",
                    remote_id_of(t, p.remote)
                ));
                out.push_str(&format!(
                    "        secret = \"{}\"\n",
                    t.psk.as_deref().unwrap_or("")
                ));
                out.push_str("    }\n");
            }

            out.push_str("}\n");
        }

        out
    }

    pub fn render_frr(input: &OverlayInput) -> String {
        let prepared = prepare(input);
        let mut out = String::new();

        out.push_str("frr defaults traditional\n");
        out.push_str("hostname iqsoft\n");
        out.push_str("log syslog informational\n");
        out.push_str("service integrated-vtysh-config\n");
        out.push_str("!\n");

        if prepared.is_empty() {
            return out;
        }

        let settings = &input.settings;

        let area = Ipv4Addr::from_str(&settings.ospf_area)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "0.0.0.0".to_string());

        for p in &prepared {
            out.push_str(&format!("interface {}\n", tunnel_interface(p.id)));
            out.push_str(" ip ospf network point-to-point\n");
            out.push_str(&format!(" ip ospf cost {}\n", p.tunnel.ospf_cost));
            out.push_str(&format!(
                " ip ospf hello-interval {}\n",
                settings.ospf_hello_secs
            ));
            out.push_str(&format!(
                " ip ospf dead-interval {}\n",
                settings.ospf_dead_secs
            ));
            out.push_str("exit\n");
            out.push_str("!\n");
        }

        let mut networks: Vec<String> = Vec::new();

        for p in &prepared {
            let network = p.inner.trunc().to_string();

            if !networks.contains(&network) {
                networks.push(network);
            }
        }

        for raw in &settings.advertised_networks {
            if let Ok(net) = Ipv4Net::from_str(raw.trim()) {
                let network = net.trunc().to_string();

                if !networks.contains(&network) {
                    networks.push(network);
                }
            }
        }

        out.push_str("router ospf\n");

        if let Some(router_id) = settings
            .router_id
            .as_deref()
            .and_then(|r| Ipv4Addr::from_str(r.trim()).ok())
        {
            out.push_str(&format!(" ospf router-id {}\n", router_id));
        }

        out.push_str(" passive-interface default\n");

        for p in &prepared {
            out.push_str(&format!(
                " no passive-interface {}\n",
                tunnel_interface(p.id)
            ));
        }

        for network in &networks {
            out.push_str(&format!(" network {} area {}\n", network, area));
        }

        out.push_str("exit\n");
        out.push_str("!\n");

        out
    }

    pub fn render_firewall_input(input: &OverlayInput) -> String {
        let prepared = prepare(input);

        if prepared.is_empty() {
            return String::new();
        }

        let mut out = String::new();
        let mut seen: Vec<(String, Ipv4Addr)> = Vec::new();

        for p in &prepared {
            let key = (p.link.interface_name.clone(), p.remote);

            if seen.contains(&key) {
                continue;
            }

            out.push_str(&format!(
                "        iifname \"{}\" ip saddr {} udp dport {{ 500, 4500 }} accept # overlay IKE\n",
                p.link.interface_name, p.remote
            ));
            out.push_str(&format!(
                "        iifname \"{}\" ip saddr {} ip protocol 50 accept # overlay ESP\n",
                p.link.interface_name, p.remote
            ));

            seen.push(key);
        }

        for p in &prepared {
            let interface = tunnel_interface(p.id);

            out.push_str(&format!(
                "        iifname \"{}\" ip protocol 89 accept # overlay OSPF\n",
                interface
            ));
            out.push_str(&format!(
                "        iifname \"{}\" ip protocol icmp icmp type echo-request limit rate 10/second accept # overlay ping\n",
                interface
            ));
        }

        out.push('\n');

        out
    }

    /// Networks this site advertises into the overlay, cleaned the same way the OSPF
    /// config cleans them (valid IPv4 CIDRs, host bits cut off, no duplicates).
    fn advertised(input: &OverlayInput) -> Vec<String> {
        let mut networks: Vec<String> = Vec::new();

        for raw in input.settings.advertised_networks.iter().take(MAX_ADVERTISED_NETWORKS) {
            if let Ok(net) = Ipv4Net::from_str(raw.trim()) {
                let network = net.trunc().to_string();

                if !networks.contains(&network) {
                    networks.push(network);
                }
            }
        }

        networks
    }

    fn tunnel_interface_set(prepared: &[Prepared<'_>]) -> String {
        prepared
            .iter()
            .map(|p| format!("\"{}\"", tunnel_interface(p.id)))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Forward-chain lines that must run BEFORE the user rules: TCP MSS clamping, so
    /// connections through a tunnel (MTU below 1500) do not stall on large packets.
    /// Empty when the overlay has no active tunnel.
    pub fn render_firewall_forward_early(input: &OverlayInput) -> String {
        let prepared = prepare(input);

        if prepared.is_empty() {
            return String::new();
        }

        let set = Self::tunnel_interface_set(&prepared);

        let mut out = String::new();

        out.push_str(&format!(
            "        oifname {{ {} }} tcp flags syn tcp option maxseg size set rt mtu # overlay MSS clamp\n",
            set
        ));
        out.push_str(&format!(
            "        iifname {{ {} }} tcp flags syn tcp option maxseg size set rt mtu # overlay MSS clamp\n",
            set
        ));
        out.push('\n');

        out
    }

    /// Forward-chain lines that run AFTER the user rules, so a user "drop" rule always
    /// wins. They let traffic cross the tunnels only to and from the networks this site
    /// advertises, nothing wider: remote sites can reach our advertised networks, and
    /// our advertised networks can reach the remote sites.
    pub fn render_firewall_forward(input: &OverlayInput) -> String {
        let prepared = prepare(input);

        if prepared.is_empty() {
            return String::new();
        }

        let networks = Self::advertised(input);

        if networks.is_empty() {
            return String::new();
        }

        let set = Self::tunnel_interface_set(&prepared);
        let nets = networks.join(", ");

        let mut out = String::new();

        out.push_str(&format!(
            "        iifname {{ {} }} ip daddr {{ {} }} accept # overlay to local networks\n",
            set, nets
        ));
        out.push_str(&format!(
            "        oifname {{ {} }} ip saddr {{ {} }} accept # local networks to overlay\n",
            set, nets
        ));
        out.push('\n');

        out
    }

    pub fn render_ip_apply(input: &OverlayInput) -> String {
        let prepared = prepare(input);
        let mut out = String::new();

        out.push_str("# IQSOFT overlay interfaces and peer routes\n");

        let mut routes: Vec<&str> = Vec::new();

        for p in &prepared {
            if !routes.contains(&p.peer_route.as_str()) {
                routes.push(p.peer_route.as_str());
            }
        }

        for route in routes {
            out.push_str(route);
            out.push('\n');
        }

        for p in &prepared {
            let interface = tunnel_interface(p.id);

            out.push_str(&format!(
                "link add {} type xfrm dev {} if_id {}\n",
                interface,
                p.link.interface_name,
                tunnel_if_id(p.id)
            ));
            out.push_str(&format!("link set {} mtu {}\n", interface, p.tunnel.mtu));
            out.push_str(&format!("addr add {} dev {}\n", p.inner, interface));
            out.push_str(&format!("link set {} up\n", interface));
        }

        out
    }

    pub fn render_ip_remove(existing: &[String]) -> String {
        let mut out = String::new();

        out.push_str("# IQSOFT overlay removal\n");
        out.push_str(&format!("route flush proto {}\n", ROUTE_PROTOCOL));

        let names: BTreeSet<&String> = existing
            .iter()
            .filter(|name| is_overlay_interface(name))
            .collect();

        for name in names {
            out.push_str(&format!("link del {}\n", name));
        }

        out
    }
}

pub async fn generate_input_rules(pool: &SqlitePool) -> Result<String, String> {
    let input = OverlayGenerator::load_input(pool).await?;
    Ok(OverlayGenerator::render_firewall_input(&input))
}

/// FORWARD lines that go before the user rules (MSS clamp).
pub async fn generate_forward_early_rules(pool: &SqlitePool) -> Result<String, String> {
    let input = OverlayGenerator::load_input(pool).await?;
    Ok(OverlayGenerator::render_firewall_forward_early(&input))
}

/// FORWARD lines that go after the user rules (tunnel traffic for advertised networks).
pub async fn generate_forward_rules(pool: &SqlitePool) -> Result<String, String> {
    let input = OverlayGenerator::load_input(pool).await?;
    Ok(OverlayGenerator::render_firewall_forward(&input))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(id: i64, interface: &str, gateway: Option<&str>) -> SdwanLink {
        let mut link: SdwanLink = serde_json::from_str(&format!(
            r#"{{"name":"wan{}","interface_name":"{}","gateway":null}}"#,
            id, interface
        ))
        .unwrap();

        link.id = Some(id);
        link.gateway = gateway.map(|g| g.to_string());
        link
    }

    fn tunnel(id: i64, link_id: i64) -> OverlayTunnel {
        let mut t: OverlayTunnel = serde_json::from_str(
            r#"{"name":"hq","link_id":1,"remote_address":"203.0.113.10",
                "inner_local":"10.255.0.1/30","inner_remote":"10.255.0.2"}"#,
        )
        .unwrap();

        t.id = Some(id);
        t.name = format!("site{}", id);
        t.link_id = link_id;
        t.remote_address = format!("203.0.113.{}", 10 + id);
        t.inner_local = format!("10.255.{}.1/30", id);
        t.inner_remote = format!("10.255.{}.2", id);
        t.psk = Some("a-long-enough-secret".to_string());
        t
    }

    fn input() -> OverlayInput {
        let mut settings = OverlaySettings::default();
        settings.enabled = true;
        settings.site_name = "branch".to_string();
        settings.router_id = Some("10.0.0.1".to_string());
        settings.advertised_networks = vec!["192.168.10.0/24".to_string()];

        OverlayInput {
            settings,
            tunnels: vec![tunnel(1, 1), tunnel(2, 2)],
            links: vec![
                link(1, "eth0", Some("192.168.1.1")),
                link(2, "eth1", None),
            ],
        }
    }

    #[test]
    fn only_xfrm_interfaces_with_a_number_are_overlay_interfaces() {
        assert!(is_overlay_interface("xfrm1"));
        assert!(is_overlay_interface("xfrm1042"));
        assert!(!is_overlay_interface("xfrm"));
        assert!(!is_overlay_interface("xfrm1a"));
        assert!(!is_overlay_interface("eth0"));
        assert!(!is_overlay_interface("xfrm1234567890123"));
    }

    #[test]
    fn a_switched_off_overlay_has_nothing_active() {
        let mut off = input();
        off.settings.enabled = false;

        assert!(OverlayGenerator::active_tunnels(&off).is_empty());
        assert!(OverlayGenerator::link_interfaces(&off).is_empty());
        assert!(!OverlayGenerator::render_swanctl(&off).contains("iqsoft-t1"));
        assert!(!OverlayGenerator::render_frr(&off).contains("router ospf"));
    }

    #[test]
    fn forward_rules_are_empty_when_nothing_is_active() {
        let mut off = input();
        off.settings.enabled = false;

        assert_eq!(OverlayGenerator::render_firewall_forward_early(&off), "");
        assert_eq!(OverlayGenerator::render_firewall_forward(&off), "");

        let mut none = input();
        none.tunnels.clear();

        assert_eq!(OverlayGenerator::render_firewall_forward_early(&none), "");
        assert_eq!(OverlayGenerator::render_firewall_forward(&none), "");
    }

    #[test]
    fn forward_rules_clamp_mss_on_every_tunnel_interface() {
        let text = OverlayGenerator::render_firewall_forward_early(&input());

        assert!(text.contains(
            "oifname { \"xfrm1\", \"xfrm2\" } tcp flags syn tcp option maxseg size set rt mtu"
        ));
        assert!(text.contains(
            "iifname { \"xfrm1\", \"xfrm2\" } tcp flags syn tcp option maxseg size set rt mtu"
        ));
    }

    #[test]
    fn forward_rules_only_open_the_advertised_networks() {
        let text = OverlayGenerator::render_firewall_forward(&input());

        assert!(text.contains(
            "iifname { \"xfrm1\", \"xfrm2\" } ip daddr { 192.168.10.0/24 } accept"
        ));
        assert!(text.contains(
            "oifname { \"xfrm1\", \"xfrm2\" } ip saddr { 192.168.10.0/24 } accept"
        ));
        assert_eq!(text.matches("accept").count(), 2);
    }

    #[test]
    fn forward_rules_need_an_advertised_network() {
        let mut data = input();
        data.settings.advertised_networks.clear();

        assert_eq!(OverlayGenerator::render_firewall_forward(&data), "");
        // The MSS clamp does not depend on the networks.
        assert!(!OverlayGenerator::render_firewall_forward_early(&data).is_empty());
    }

    #[test]
    fn forward_rules_clean_the_advertised_networks() {
        let mut data = input();
        data.settings.advertised_networks = vec![
            "192.168.10.7/24".to_string(),
            "192.168.10.0/24".to_string(),
            "not-a-network".to_string(),
            "10.1.0.0/16".to_string(),
        ];

        let text = OverlayGenerator::render_firewall_forward(&data);

        assert!(text.contains("ip daddr { 192.168.10.0/24, 10.1.0.0/16 }"));
        assert!(!text.contains("not-a-network"));
        assert!(!text.contains("192.168.10.7"));
    }

    #[test]
    fn forward_rules_skip_broken_tunnels() {
        let mut data = input();
        data.tunnels[1].psk = Some("has\"quote-in-the-secret".to_string());

        let text = OverlayGenerator::render_firewall_forward(&data);

        assert!(text.contains("{ \"xfrm1\" }"));
        assert!(!text.contains("xfrm2"));
    }

    #[test]
    fn disabled_and_broken_tunnels_are_left_out() {
        let mut data = input();
        data.tunnels[0].enabled = false;
        assert_eq!(OverlayGenerator::active_tunnels(&data).len(), 1);

        let mut data = input();
        data.tunnels[1].psk = Some("has\"quote-in-the-secret".to_string());
        assert_eq!(OverlayGenerator::active_tunnels(&data).len(), 1);

        let mut data = input();
        data.tunnels[1].link_id = 99;
        assert_eq!(OverlayGenerator::active_tunnels(&data).len(), 1);

        let mut data = input();
        data.tunnels[0].local_id = Some("bad id;".to_string());
        assert_eq!(OverlayGenerator::active_tunnels(&data).len(), 1);
    }

    #[test]
    fn the_wan_interfaces_are_listed_once_and_sorted() {
        let mut data = input();
        data.tunnels.push(tunnel(3, 1));

        assert_eq!(
            OverlayGenerator::link_interfaces(&data),
            vec!["eth0".to_string(), "eth1".to_string()]
        );
    }

    #[test]
    fn a_psk_tunnel_is_written_with_ids_and_the_secret() {
        let text = OverlayGenerator::render_swanctl(&input());

        assert!(text.contains("iqsoft-t1 {"));
        assert!(text.contains("iqsoft-t2 {"));
        assert!(text.contains("remote_addrs = 203.0.113.11"));
        assert!(text.contains("proposals = aes256gcm16-prfsha384-ecp384"));
        assert!(text.contains("esp_proposals = aes256gcm16-ecp384"));
        assert!(text.contains("if_id_in = 1001"));
        assert!(text.contains("if_id_out = 1002"));
        assert!(text.contains("dpd_delay = 10s"));
        assert!(text.contains("id-local = branch"));
        assert!(text.contains("id-remote = 203.0.113.12"));
        assert!(text.contains("secret = \"a-long-enough-secret\""));
        assert!(text.contains("start_action = start"));
    }

    #[test]
    fn a_tunnel_that_only_answers_does_not_start_itself() {
        let mut data = input();
        data.tunnels[0].initiate = false;

        let text = OverlayGenerator::render_swanctl(&data);

        assert!(text.contains("start_action = none"));
        assert!(text.contains("start_action = start"));
    }

    #[test]
    fn a_certificate_tunnel_names_its_files_and_has_no_secret() {
        let mut data = input();
        data.tunnels.truncate(1);
        data.tunnels[0].auth_method = "cert".to_string();
        data.tunnels[0].psk = None;
        data.tunnels[0].local_cert = Some("site.pem".to_string());
        data.tunnels[0].local_key = Some("site.key".to_string());
        data.tunnels[0].remote_ca = Some("ca.pem".to_string());

        let text = OverlayGenerator::render_swanctl(&data);

        assert!(text.contains("auth = pubkey"));
        assert!(text.contains("certs = site.pem"));
        assert!(text.contains("cacerts = ca.pem"));
        assert!(!text.contains("secrets {"));

        let files = OverlayGenerator::required_files(&data);
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].kind, FileKind::Certificate);
        assert_eq!(files[1].kind, FileKind::PrivateKey);
        assert_eq!(files[1].name, "site.key");
        assert_eq!(files[2].kind, FileKind::CaCertificate);
        assert_eq!(files[2].tunnel, "site1");
    }

    #[test]
    fn psk_tunnels_need_no_files() {
        assert!(OverlayGenerator::required_files(&input()).is_empty());
    }

    #[test]
    fn the_charon_file_keeps_the_service_from_installing_routes() {
        let text = OverlayGenerator::render_charon_conf();

        assert!(text.contains("install_routes = no"));
    }

    #[test]
    fn the_routing_config_joins_each_tunnel_and_the_advertised_networks() {
        let text = OverlayGenerator::render_frr(&input());

        assert!(text.contains("interface xfrm1\n"));
        assert!(text.contains("interface xfrm2\n"));
        assert!(text.contains(" ip ospf cost 10\n"));
        assert!(text.contains(" ip ospf hello-interval 2\n"));
        assert!(text.contains(" ip ospf dead-interval 8\n"));
        assert!(text.contains(" ospf router-id 10.0.0.1\n"));
        assert!(text.contains(" passive-interface default\n"));
        assert!(text.contains(" no passive-interface xfrm1\n"));
        assert!(text.contains(" network 10.255.1.0/30 area 0.0.0.0\n"));
        assert!(text.contains(" network 10.255.2.0/30 area 0.0.0.0\n"));
        assert!(text.contains("network 192.168.10.0/24 area 0.0.0.0"));
    }

    #[test]
    fn the_configured_cost_is_written_per_tunnel() {
        let mut data = input();
        data.tunnels[0].ospf_cost = 99;

        let text = OverlayGenerator::render_frr(&data);

        assert!(text.contains(" ip ospf cost 99\n"));
        assert!(text.contains(" ip ospf cost 10\n"));
    }

    #[test]
    fn a_network_is_never_listed_twice() {
        let mut data = input();
        data.settings.advertised_networks = vec![
            "10.255.1.0/30".to_string(),
            "192.168.10.0/24".to_string(),
            "192.168.10.0/24".to_string(),
        ];

        let text = OverlayGenerator::render_frr(&data);

        assert_eq!(text.matches("network 10.255.1.0/30").count(), 1);
        assert_eq!(text.matches("network 192.168.10.0/24").count(), 1);
    }

    #[test]
    fn the_interfaces_and_peer_routes_are_created_in_a_workable_order() {
        let text = OverlayGenerator::render_ip_apply(&input());
        let lines: Vec<&str> = text.lines().collect();

        let route_one = lines
            .iter()
            .position(|l| *l == "route replace 203.0.113.11/32 via 192.168.1.1 dev eth0 proto 252")
            .unwrap();
        let route_two = lines
            .iter()
            .position(|l| *l == "route replace 203.0.113.12/32 dev eth1 proto 252")
            .unwrap();
        let add_one = lines
            .iter()
            .position(|l| *l == "link add xfrm1 type xfrm dev eth0 if_id 1001")
            .unwrap();
        let up_two = lines.iter().position(|l| *l == "link set xfrm2 up").unwrap();

        assert!(route_one < add_one);
        assert!(route_two < add_one);
        assert!(add_one < up_two);
        assert!(lines.contains(&"link set xfrm1 mtu 1400"));
        assert!(lines.contains(&"addr add 10.255.1.1/30 dev xfrm1"));
        assert!(!text.contains("removal"));
    }

    #[test]
    fn the_removal_script_clears_the_routes_and_only_overlay_interfaces() {
        let existing = vec![
            "xfrm9".to_string(),
            "eth0".to_string(),
            "xfrm1".to_string(),
            "xfrm1".to_string(),
            "xfrm; reboot".to_string(),
        ];

        let text = OverlayGenerator::render_ip_remove(&existing);

        assert!(text.contains("removal"));
        assert!(text.contains("route flush proto 252\n"));
        assert!(text.contains("link del xfrm1\n"));
        assert!(text.contains("link del xfrm9\n"));
        assert_eq!(text.matches("link del xfrm1\n").count(), 1);
        assert!(!text.contains("eth0"));
        assert!(!text.contains("reboot"));
    }

    #[test]
    fn rendering_is_stable() {
        let one = input();
        let two = input();

        assert_eq!(
            OverlayGenerator::render_swanctl(&one),
            OverlayGenerator::render_swanctl(&two)
        );
        assert_eq!(
            OverlayGenerator::render_frr(&one),
            OverlayGenerator::render_frr(&two)
        );
        assert_eq!(
            OverlayGenerator::render_ip_apply(&one),
            OverlayGenerator::render_ip_apply(&two)
        );
    }

    #[test]
    fn the_firewall_opens_only_the_peers_and_the_tunnel_protocols() {
        let text = OverlayGenerator::render_firewall_input(&input());

        assert!(text.contains(
            "iifname \"eth0\" ip saddr 203.0.113.11 udp dport { 500, 4500 } accept"
        ));
        assert!(text.contains("iifname \"eth0\" ip saddr 203.0.113.11 ip protocol 50 accept"));
        assert!(text.contains(
            "iifname \"eth1\" ip saddr 203.0.113.12 udp dport { 500, 4500 } accept"
        ));
        assert!(text.contains("iifname \"xfrm1\" ip protocol 89 accept"));
        assert!(text.contains("iifname \"xfrm2\" ip protocol 89 accept"));
        assert!(text.contains("iifname \"xfrm1\" ip protocol icmp icmp type echo-request"));
    }

    #[test]
    fn the_same_peer_on_the_same_link_is_opened_once() {
        let mut data = input();
        data.tunnels[1].link_id = 1;
        data.tunnels[1].remote_address = data.tunnels[0].remote_address.clone();

        let text = OverlayGenerator::render_firewall_input(&data);

        assert_eq!(text.matches("udp dport { 500, 4500 } accept").count(), 1);
        assert_eq!(text.matches("ip protocol 50 accept").count(), 1);
        assert_eq!(text.matches("ip protocol 89 accept").count(), 2);
    }

    #[test]
    fn a_switched_off_overlay_opens_nothing() {
        let mut off = input();
        off.settings.enabled = false;

        assert_eq!(OverlayGenerator::render_firewall_input(&off), "");
    }
}
