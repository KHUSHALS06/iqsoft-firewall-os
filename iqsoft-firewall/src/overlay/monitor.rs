//! The overlay monitor.
//!
//! Every two seconds it looks at every enabled tunnel and works out three things:
//!
//!   - the tunnel service's view (is the IKE session up, is the child SA installed, how
//!     long, how many bytes), read with one `swanctl --list-sas` for all tunnels
//!   - the routing view (is the OSPF neighbour on the tunnel in the Full state), read with
//!     one `vtysh ... json` for all tunnels
//!   - the quality (latency, jitter and loss), by pinging the far end of the tunnel through the
//!     tunnel interface, about every five seconds
//!
//! The result goes through `next_status`, so one lost ping never flips a tunnel: it goes
//! down after three failed probes in a row and comes back after two good ones. A tunnel
//! whose child SA is not installed is down at once (the tunnel service already did its own
//! dead peer detection before it dropped the SA).
//!
//! The quality also drives the OSPF cost. The probes of the last ten rounds are averaged
//! and put into one of four bands (the worst of the loss, latency and jitter bands). A worse band is applied after two rounds in a row, a
//! better one only after four, so a bad minute does not make traffic jump between paths.
//! The cost is the configured one times 1, 2, 4 or 10, and is changed live through vtysh
//! (nothing is committed or restarted). While a tunnel stays in a bad band the cost is sent
//! again about once a minute, so it also survives a restart of the routing service.
//!
//! While the overlay is switched off the monitor does nothing at all.

use crate::{
    models::overlay::{
        tunnel_connection_name, tunnel_interface, OverlayTunnel, OverlayTunnelStatus,
        MAX_ERROR_LEN, MAX_OSPF_COST, MIN_OSPF_COST,
    },
    overlay::generator::is_overlay_interface,
    repository::overlay_repository::OverlayRepository,
    sdwan::health::{self, ProbeOutcome},
};
use sqlx::SqlitePool;
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;

const TICK: Duration = Duration::from_secs(2);

/// How often a tunnel is pinged, and how often its status is saved when nothing changed.
const PING_INTERVAL_SECS: i64 = 5;
const PING_TIMEOUT_SECS: i64 = 2;

/// A tunnel goes down after this many failed probes in a row, and comes back after this
/// many good ones.
const FAIL_THRESHOLD: i64 = 3;
const RECOVER_THRESHOLD: i64 = 2;

/// The quality is judged on the last WINDOW probes, once at least MIN_SAMPLES exist.
const WINDOW: usize = 10;
const MIN_SAMPLES: usize = 3;
const TRIM_FROM_SAMPLES: usize = 6;

/// Rounds in a row in a worse (better) band before the cost follows.
const WORSEN_AFTER: u32 = 2;
const RECOVER_AFTER: u32 = 4;

/// While a tunnel sits in a bad band, its cost is sent again this often.
const COST_REFRESH_SECS: i64 = 60;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// What the cost is multiplied by in each quality band.
pub const BAND_FACTORS: [i64; 4] = [1, 2, 4, 10];

const NOT_APPLIED: &str = "Not applied yet - commit the overlay to start this tunnel";
const SERVICE_DOWN: &str = "The tunnel service is not running";
const NEGOTIATING: &str = "Negotiating with the peer";
const NOT_ESTABLISHED: &str = "The tunnel is not established";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundResult {
    /// How many tunnels were looked at.
    pub checked: usize,
    /// How many of them changed state (unknown / up / down).
    pub changed: usize,
    /// How many OSPF costs were changed.
    pub cost_changes: usize,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn limit_error(text: &str) -> String {
    text.chars().take(MAX_ERROR_LEN).collect()
}

fn blank_status(tunnel_id: i64) -> OverlayTunnelStatus {
    OverlayTunnelStatus {
        tunnel_id,
        state: "unknown".to_string(),
        ike_state: "unknown".to_string(),
        child_state: "unknown".to_string(),
        routing_state: "unknown".to_string(),
        latency_ms: None,
        jitter_ms: None,
        loss_pct: None,
        uptime_secs: None,
        bytes_in: None,
        bytes_out: None,
        applied_cost: None,
        consecutive_fail: 0,
        consecutive_ok: 0,
        last_check: None,
        last_change: None,
        last_error: None,
    }
}

// ------------------------------------------------------- reading the tunnel service

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IkeKind {
    #[default]
    Down,
    Connecting,
    Established,
}

/// What `swanctl --list-sas` says about one tunnel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SaInfo {
    pub ike: IkeKind,
    pub established_secs: Option<i64>,
    pub child_installed: bool,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
}

fn leading_number(text: &str) -> Option<i64> {
    let digits: String = text
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();

    digits.parse().ok()
}

fn ike_kind(word: &str) -> IkeKind {
    match word {
        "ESTABLISHED" | "REKEYING" | "REKEYED" => IkeKind::Established,
        "CONNECTING" => IkeKind::Connecting,
        _ => IkeKind::Down,
    }
}

/// Reads the output of `swanctl --list-sas`, for example:
///
/// ```text
/// iqsoft-t1: #1, ESTABLISHED, IKEv2, 7a1b..._i* 1122..._r
///   local  'branch' @ 192.168.1.5[4500]
///   remote 'hq' @ 203.0.113.11[4500]
///   AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
///   established 331s ago, rekeying in 13957s
///   iqsoft-t1: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256/ECP_384
///     installed 331s ago, rekeying in 3095s, expires in 3629s
///     in  cc5a8a65,   1234 bytes,     5 packets
///     out ce7a7e0f,   5678 bytes,     7 packets
/// ```
///
/// The key is the connection name. When a tunnel has two IKE sessions (while one is
/// being replaced), the established one is the one that counts.
pub fn parse_sas(output: &str) -> HashMap<String, SaInfo> {
    let mut map: HashMap<String, SaInfo> = HashMap::new();
    // The name of the session whose lines are being read (None for one that is ignored).
    let mut current: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        let indented = line.starts_with(' ') || line.starts_with('\t');

        if !indented {
            current = None;

            let Some((name, rest)) = trimmed.split_once(": #") else {
                continue;
            };

            let kind = ike_kind(rest.split(',').nth(1).map(|s| s.trim()).unwrap_or(""));

            let keep = match map.get(name) {
                None => true,
                Some(existing) => {
                    existing.ike != IkeKind::Established && kind == IkeKind::Established
                }
            };

            if keep {
                map.insert(
                    name.to_string(),
                    SaInfo {
                        ike: kind,
                        ..Default::default()
                    },
                );
                current = Some(name.to_string());
            }

            continue;
        }

        let Some(name) = &current else {
            continue;
        };
        let Some(info) = map.get_mut(name) else {
            continue;
        };

        if let Some(rest) = trimmed.strip_prefix("established ") {
            info.established_secs = leading_number(rest);
        } else if trimmed.contains(": #") && trimmed.contains(", reqid ") {
            let state = trimmed.split(',').nth(2).map(|s| s.trim()).unwrap_or("");

            if matches!(state, "INSTALLED" | "REKEYING" | "REKEYED") {
                info.child_installed = true;
            }
        } else if trimmed.starts_with("in ") || trimmed.starts_with("out ") {
            let bytes = trimmed
                .split(',')
                .find(|part| part.contains("bytes"))
                .and_then(|part| leading_number(part));

            if let Some(bytes) = bytes {
                let slot = if trimmed.starts_with("in ") {
                    &mut info.bytes_in
                } else {
                    &mut info.bytes_out
                };

                *slot = Some(slot.unwrap_or(0).saturating_add(bytes));
            }
        }
    }

    map
}

// ------------------------------------------------------------- reading the routing

fn routing_rank(state: &str) -> u8 {
    match state {
        "full" => 2,
        "forming" => 1,
        _ => 0,
    }
}

/// Reads the output of `vtysh -c "show ip ospf neighbor json"`. The result maps an
/// interface name to the best neighbour state on it: "full", "forming" or "down".
///
/// The key names differ a little between versions of the routing software, so several
/// are tried. An error means the text was not JSON (for example the routing daemon
/// answered that OSPF is not configured).
pub fn parse_ospf_neighbors(json: &str) -> Result<HashMap<String, &'static str>, String> {
    let mut found: HashMap<String, &'static str> = HashMap::new();
    let text = json.trim();

    if text.is_empty() {
        return Ok(found);
    }

    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| text.lines().next().unwrap_or("unreadable answer").to_string())?;

    let Some(neighbors) = value.get("neighbors").and_then(|v| v.as_object()) else {
        return Ok(found);
    };

    for entry in neighbors.values() {
        let list: Vec<&serde_json::Value> = match entry {
            serde_json::Value::Array(items) => items.iter().collect(),
            serde_json::Value::Object(_) => vec![entry],
            _ => Vec::new(),
        };

        for neighbor in list {
            let interface = ["ifaceName", "interfaceName"]
                .iter()
                .find_map(|key| neighbor.get(*key).and_then(|v| v.as_str()))
                .unwrap_or("");

            // "xfrm1:10.255.1.1" -> "xfrm1"
            let interface = interface.split(':').next().unwrap_or("");

            if interface.is_empty() {
                continue;
            }

            let state_text = ["converged", "nbrState", "state"]
                .iter()
                .find_map(|key| neighbor.get(*key).and_then(|v| v.as_str()))
                .unwrap_or("");

            let state: &'static str = if state_text.starts_with("Full") {
                "full"
            } else if state_text.starts_with("Down") || state_text.is_empty() {
                "down"
            } else {
                "forming"
            };

            let best = found.entry(interface.to_string()).or_insert("down");
            if routing_rank(state) > routing_rank(best) {
                *best = state;
            }
        }
    }

    Ok(found)
}

// ------------------------------------------------------------------ one observation

/// Everything learned about one tunnel in one round.
#[derive(Debug, Clone)]
pub struct Observation {
    pub ike: &'static str,
    pub child: &'static str,
    pub routing: &'static str,
    pub uptime_secs: Option<i64>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    /// None when the tunnel was not pinged this round.
    pub ping: Option<ProbeOutcome>,
    pub error: Option<String>,
}

pub fn observe_tunnel(
    sa: Option<&SaInfo>,
    sas_unavailable: bool,
    neighbor: Option<&'static str>,
    routing_unavailable: bool,
    applied: bool,
) -> Observation {
    let mut observation = Observation {
        ike: "down",
        child: "down",
        routing: "down",
        uptime_secs: None,
        bytes_in: None,
        bytes_out: None,
        ping: None,
        error: None,
    };

    if !applied {
        observation.error = Some(NOT_APPLIED.to_string());
        return observation;
    }

    if sas_unavailable {
        observation.error = Some(SERVICE_DOWN.to_string());
        return observation;
    }

    if let Some(sa) = sa {
        observation.ike = match sa.ike {
            IkeKind::Established => "established",
            IkeKind::Connecting => "connecting",
            IkeKind::Down => "down",
        };

        if sa.ike == IkeKind::Established {
            observation.uptime_secs = sa.established_secs;
        }

        if sa.child_installed {
            observation.child = "installed";
            observation.bytes_in = sa.bytes_in;
            observation.bytes_out = sa.bytes_out;
        }
    }

    observation.routing = if routing_unavailable {
        "down"
    } else {
        match neighbor {
            Some(state) => state,
            None if observation.child == "installed" => "forming",
            None => "down",
        }
    };

    observation
}

/// Whether a tunnel is pinged in this round. A tunnel whose child SA just appeared is
/// pinged at once, so it does not stay "down" for a whole interval.
pub fn ping_due(
    previous: &OverlayTunnelStatus,
    last_ping: Option<i64>,
    now: i64,
    force: bool,
) -> bool {
    if force || previous.child_state != "installed" {
        return true;
    }

    match last_ping {
        None => true,
        Some(last) => now < last || now - last >= PING_INTERVAL_SECS,
    }
}

/// Works out the new status of a tunnel from its old status and the latest observation.
///
///   - without an installed child SA the tunnel is down at once
///   - an "up" tunnel goes down after FAIL_THRESHOLD failed probes in a row
///   - a "down" tunnel comes back after RECOVER_THRESHOLD good probes in a row
///   - a tunnel that was never probed ("unknown") is trusted on its first good probe
///   - a round without a probe keeps the old verdict
pub fn next_status(
    previous: &OverlayTunnelStatus,
    observation: &Observation,
    now: i64,
) -> OverlayTunnelStatus {
    let mut next = previous.clone();

    next.last_check = Some(now);
    next.ike_state = observation.ike.to_string();
    next.child_state = observation.child.to_string();
    next.routing_state = observation.routing.to_string();
    next.uptime_secs = observation.uptime_secs;
    next.bytes_in = observation.bytes_in;
    next.bytes_out = observation.bytes_out;

    if observation.child != "installed" {
        next.state = "down".to_string();
        next.consecutive_ok = 0;
        next.consecutive_fail = previous.consecutive_fail.saturating_add(1);
        next.latency_ms = None;
        next.jitter_ms = None;
        next.loss_pct = None;

        let message = match observation.error.as_deref() {
            Some(error) => error,
            None if observation.ike == "connecting" => NEGOTIATING,
            None => NOT_ESTABLISHED,
        };
        next.last_error = Some(limit_error(message));
    } else if let Some(ping) = &observation.ping {
        if ping.success {
            next.consecutive_ok = previous.consecutive_ok.saturating_add(1);
            next.consecutive_fail = 0;
            next.latency_ms = ping.latency_ms;
            next.jitter_ms = ping.jitter_ms;
            next.loss_pct = Some(ping.loss_pct);
            next.last_error = None;
        } else {
            next.consecutive_fail = previous.consecutive_fail.saturating_add(1);
            next.consecutive_ok = 0;
            next.latency_ms = None;
            next.jitter_ms = None;
            next.loss_pct = Some(ping.loss_pct);
            next.last_error = ping.error.as_deref().map(limit_error);
        }

        let new_state = match previous.state.as_str() {
            "up" => {
                if !ping.success && next.consecutive_fail >= FAIL_THRESHOLD {
                    "down"
                } else {
                    "up"
                }
            }
            "down" => {
                if ping.success && next.consecutive_ok >= RECOVER_THRESHOLD {
                    "up"
                } else {
                    "down"
                }
            }
            _ => {
                if ping.success {
                    "up"
                } else if next.consecutive_fail >= FAIL_THRESHOLD {
                    "down"
                } else {
                    "unknown"
                }
            }
        };

        next.state = new_state.to_string();
    }

    if next.state != previous.state {
        next.last_change = Some(now);
    }

    next
}

// ------------------------------------------------------------------- the OSPF cost

pub fn loss_band(loss_pct: f64) -> u8 {
    if loss_pct < 2.0 {
        0
    } else if loss_pct < 5.0 {
        1
    } else if loss_pct < 15.0 {
        2
    } else {
        3
    }
}

pub fn latency_band(latency_ms: f64) -> u8 {
    if latency_ms < 100.0 {
        0
    } else if latency_ms < 250.0 {
        1
    } else if latency_ms < 500.0 {
        2
    } else {
        3
    }
}

/// Jitter is how much the delay wobbles from one probe to the next. Voice and video
/// suffer from it long before a tunnel looks slow, so it gets its own bands.
pub fn jitter_band(jitter_ms: f64) -> u8 {
    if jitter_ms < 30.0 {
        0
    } else if jitter_ms < 75.0 {
        1
    } else if jitter_ms < 150.0 {
        2
    } else {
        3
    }
}

/// The OSPF cost for a quality band: the configured cost times the band's factor, kept
/// inside what OSPF accepts.
pub fn cost_for(configured: i64, band: u8) -> i64 {
    let factor = BAND_FACTORS[(band as usize).min(BAND_FACTORS.len() - 1)];

    configured
        .saturating_mul(factor)
        .clamp(MIN_OSPF_COST, MAX_OSPF_COST)
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    loss_pct: i64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
}

/// The band of the average of the last probes: the worst of the loss band, the latency
/// band and the jitter band.
fn measured_band(window: &VecDeque<Sample>) -> u8 {
    if window.is_empty() {
        return 0;
    }

    let mut losses: Vec<f64> = window.iter().map(|s| s.loss_pct as f64).collect();

    if losses.len() >= TRIM_FROM_SAMPLES {
        let worst = losses
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(index, _)| index);

        if let Some(index) = worst {
            losses.remove(index);
        }
    }

    let loss = losses.iter().sum::<f64>() / losses.len() as f64;

    let latencies: Vec<f64> = window.iter().filter_map(|s| s.latency_ms).collect();
    let latency_band = if latencies.is_empty() {
        0
    } else {
        latency_band(latencies.iter().sum::<f64>() / latencies.len() as f64)
    };

    // A probe that did not measure jitter does not count as steady or as shaky.
    let jitters: Vec<f64> = window.iter().filter_map(|s| s.jitter_ms).collect();
    let jitter_band = if jitters.is_empty() {
        0
    } else {
        jitter_band(jitters.iter().sum::<f64>() / jitters.len() as f64)
    };

    loss_band(loss).max(latency_band).max(jitter_band)
}

/// Decides when a new band is applied. Worse needs WORSEN_AFTER rounds in a row, better
/// needs RECOVER_AFTER, and a round in the band that is already applied starts over.
/// When it moves, it moves to the mildest worse band (or the strictest better band) seen
/// during the streak, so it never overshoots.
#[derive(Debug, Default)]
struct CostTracker {
    applied: u8,
    worse_count: u32,
    worse_min: u8,
    better_count: u32,
    better_max: u8,
}

impl CostTracker {
    fn observe(&mut self, measured: u8) -> Option<u8> {
        if measured > self.applied {
            self.better_count = 0;
            self.worse_min = if self.worse_count == 0 {
                measured
            } else {
                self.worse_min.min(measured)
            };
            self.worse_count += 1;

            if self.worse_count >= WORSEN_AFTER {
                self.applied = self.worse_min;
                self.worse_count = 0;
                return Some(self.applied);
            }
        } else if measured < self.applied {
            self.worse_count = 0;
            self.better_max = if self.better_count == 0 {
                measured
            } else {
                self.better_max.max(measured)
            };
            self.better_count += 1;

            if self.better_count >= RECOVER_AFTER {
                self.applied = self.better_max;
                self.better_count = 0;
                return Some(self.applied);
            }
        } else {
            self.worse_count = 0;
            self.better_count = 0;
        }

        None
    }
}

// -------------------------------------------------------------- what is remembered

#[derive(Debug, Default)]
struct TunnelMemory {
    window: VecDeque<Sample>,
    tracker: CostTracker,
    last_ping: Option<i64>,
    last_cost_push: Option<i64>,
}

/// What the monitor remembers between rounds. Losing it is harmless: the quality is
/// measured again from scratch.
#[derive(Debug, Default)]
pub struct MonitorState {
    tunnels: HashMap<i64, TunnelMemory>,
}

// -------------------------------------------------------------------- the outside

/// Everything the monitor needs from the system, apart from the ping (which is passed in
/// separately so the pings of all tunnels can run at the same time). The real one talks to
/// the tunnel service and the routing daemon; the tests use a fake.
#[allow(async_fn_in_trait)]
trait Backend {
    fn interface_exists(&self, name: &str) -> bool;
    async fn list_sas(&self) -> Result<String, String>;
    async fn ospf_neighbors(&self) -> Result<String, String>;
    async fn set_ospf_cost(&self, interface: &str, cost: i64) -> Result<(), String>;
}

async fn run_command(program: &str, args: &[&str]) -> Result<String, String> {
    use tokio::process::Command;

    let child = Command::new(program).args(args).kill_on_drop(true).output();

    let output = match tokio::time::timeout(COMMAND_TIMEOUT, child).await {
        Err(_) => {
            return Err(format!(
                "{} did not finish within {} seconds",
                program,
                COMMAND_TIMEOUT.as_secs()
            ));
        }
        Ok(Err(e)) => return Err(format!("could not run {}: {}", program, e)),
        Ok(Ok(output)) => output,
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();

    if output.status.success() {
        return Ok(stdout);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !stderr.is_empty() {
        Err(stderr)
    } else if !stdout.is_empty() {
        Err(stdout)
    } else {
        Err(format!("{} exited with {}", program, output.status))
    }
}

struct SystemBackend;

impl Backend for SystemBackend {
    fn interface_exists(&self, name: &str) -> bool {
        Path::new(&format!("/sys/class/net/{}", name)).exists()
    }

    async fn list_sas(&self) -> Result<String, String> {
        if cfg!(test) {
            return Err("swanctl is not touched in test builds".to_string());
        }

        run_command("swanctl", &["--list-sas"]).await
    }

    async fn ospf_neighbors(&self) -> Result<String, String> {
        if cfg!(test) {
            return Err("vtysh is not touched in test builds".to_string());
        }

        run_command("vtysh", &["-c", "show ip ospf neighbor json"]).await
    }

    async fn set_ospf_cost(&self, interface: &str, cost: i64) -> Result<(), String> {
        if cfg!(test) {
            return Err("vtysh is not touched in test builds".to_string());
        }

        if !is_overlay_interface(interface) {
            return Err(format!("'{}' is not an overlay interface", interface));
        }

        if !(MIN_OSPF_COST..=MAX_OSPF_COST).contains(&cost) {
            return Err(format!("OSPF cost {} is out of range", cost));
        }

        let interface_command = format!("interface {}", interface);
        let cost_command = format!("ip ospf cost {}", cost);

        let output = run_command(
            "vtysh",
            &[
                "-c",
                "configure terminal",
                "-c",
                &interface_command,
                "-c",
                &cost_command,
            ],
        )
        .await?;

        // vtysh reports a refused command with a line that starts with '%'.
        match output.lines().find(|l| l.trim_start().starts_with('%')) {
            Some(line) => Err(line.trim().to_string()),
            None => Ok(()),
        }
    }
}

/// The real ping: through the tunnel interface, to the far end of the tunnel.
async fn real_ping(interface: String, target: String, timeout_secs: i64) -> ProbeOutcome {
    health::probe(&interface, &target, timeout_secs, None).await
}

// --------------------------------------------------------------------- one round

async fn push_cost<B: Backend>(
    backend: &B,
    tunnel: &OverlayTunnel,
    id: i64,
    band: u8,
) -> Result<i64, String> {
    let cost = cost_for(tunnel.ospf_cost, band);

    backend
        .set_ospf_cost(&tunnel_interface(id), cost)
        .await?;

    Ok(cost)
}

/// One round: read the tunnel service and the routing once, ping the tunnels that are due
/// (all at the same time), save what changed and adjust the OSPF costs.
/// With `force` every enabled tunnel is pinged, due or not.
async fn round_with<B, F, Fut>(
    backend: &B,
    pool: &SqlitePool,
    state: &mut MonitorState,
    now: i64,
    force: bool,
    pinger: F,
) -> Result<RoundResult, String>
where
    B: Backend,
    F: Fn(String, String, i64) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ProbeOutcome> + Send + 'static,
{
    let settings = OverlayRepository::get_settings(pool)
        .await
        .map_err(|e| e.to_string())?;

    if !settings.enabled {
        state.tunnels.clear();
        return Ok(RoundResult::default());
    }

    let tunnels: Vec<OverlayTunnel> = OverlayRepository::list_tunnels(pool)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|t| t.enabled && t.id.is_some())
        .collect();

    state
        .tunnels
        .retain(|id, _| tunnels.iter().any(|t| t.id == Some(*id)));

    if tunnels.is_empty() {
        return Ok(RoundResult::default());
    }

    let statuses: HashMap<i64, OverlayTunnelStatus> = OverlayRepository::list_statuses(pool)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|s| (s.tunnel_id, s))
        .collect();

    // One look at the tunnel service and one at the routing, for all tunnels.
    let (sas, sas_unavailable) = match backend.list_sas().await {
        Ok(text) => (parse_sas(&text), false),
        Err(_) => (HashMap::new(), true),
    };

    let (neighbors, routing_unavailable) = match backend.ospf_neighbors().await {
        Ok(text) => match parse_ospf_neighbors(&text) {
            Ok(map) => (map, false),
            Err(_) => (HashMap::new(), true),
        },
        Err(_) => (HashMap::new(), true),
    };

    struct Seen {
        id: i64,
        tunnel: OverlayTunnel,
        previous: OverlayTunnelStatus,
        observation: Observation,
        ping_due: bool,
    }

    let mut seen: Vec<Seen> = Vec::new();

    for tunnel in tunnels {
        let Some(id) = tunnel.id else {
            continue;
        };

        let previous = statuses
            .get(&id)
            .cloned()
            .unwrap_or_else(|| blank_status(id));

        let interface = tunnel_interface(id);

        let observation = observe_tunnel(
            sas.get(&tunnel_connection_name(id)),
            sas_unavailable,
            neighbors.get(&interface).copied(),
            routing_unavailable,
            backend.interface_exists(&interface),
        );

        let last_ping = state.tunnels.get(&id).and_then(|m| m.last_ping);
        let ping_due =
            observation.child == "installed" && ping_due(&previous, last_ping, now, force);

        seen.push(Seen {
            id,
            tunnel,
            previous,
            observation,
            ping_due,
        });
    }

    // Ping every tunnel that is due, all at once.
    let mut set = JoinSet::new();

    for item in seen.iter().filter(|s| s.ping_due) {
        let id = item.id;
        let interface = tunnel_interface(id);
        let target = item.tunnel.inner_remote.clone();
        let pinger = pinger.clone();

        set.spawn(async move { (id, pinger(interface, target, PING_TIMEOUT_SECS).await) });
    }

    let mut outcomes: HashMap<i64, ProbeOutcome> = HashMap::new();

    while let Some(joined) = set.join_next().await {
        if let Ok((id, outcome)) = joined {
            outcomes.insert(id, outcome);
        }
    }

    let mut result = RoundResult::default();

    for item in seen {
        let Seen {
            id,
            tunnel,
            previous,
            mut observation,
            ..
        } = item;

        result.checked += 1;

        observation.ping = outcomes.remove(&id);
        let pinged = observation.ping.is_some();
        let carries = observation.child == "installed";

        let mut next = next_status(&previous, &observation, now);

        let memory = state.tunnels.entry(id).or_default();

        if pinged {
            memory.last_ping = Some(now);
        }

        // The quality of the last probes. A tunnel that is down has no quality.
        if !carries || next.state == "down" {
            memory.window.clear();
        } else if let Some(ping) = &observation.ping {
            memory.window.push_back(Sample {
                loss_pct: ping.loss_pct,
                latency_ms: ping.latency_ms,
                jitter_ms: ping.jitter_ms,
            });

            while memory.window.len() > WINDOW {
                memory.window.pop_front();
            }
        }

        // The OSPF cost follows the quality.
        let mut cost_changed = false;

        if carries && next.state != "down" {
            if pinged && memory.window.len() >= MIN_SAMPLES {
                let before = memory.tracker.applied;

                if let Some(band) = memory.tracker.observe(measured_band(&memory.window)) {
                    match push_cost(backend, &tunnel, id, band).await {
                        Ok(cost) => {
                            memory.last_cost_push = Some(now);
                            cost_changed = true;
                            result.cost_changes += 1;

                            println!(
                                "overlay: tunnel '{}' OSPF cost is now {} (quality band {})",
                                tunnel.name, cost, band
                            );
                        }
                        Err(e) => {
                            // Not applied: the tracker tries again on the next rounds.
                            memory.tracker.applied = before;
                            eprintln!(
                                "overlay: could not change the OSPF cost of '{}': {}",
                                tunnel.name, e
                            );
                        }
                    }
                }
            }

            let refresh_due = memory
                .last_cost_push
                .map_or(true, |last| now < last || now - last >= COST_REFRESH_SECS);

            if !cost_changed && memory.tracker.applied > 0 && refresh_due {
                match push_cost(backend, &tunnel, id, memory.tracker.applied).await {
                    Ok(_) => memory.last_cost_push = Some(now),
                    Err(e) => eprintln!(
                        "overlay: could not refresh the OSPF cost of '{}': {}",
                        tunnel.name, e
                    ),
                }
            }
        }

        next.applied_cost = Some(cost_for(tunnel.ospf_cost, memory.tracker.applied));

        // Save when something worth knowing changed, and otherwise once per interval.
        let state_changed = next.state != previous.state;

        let significant = state_changed
            || next.ike_state != previous.ike_state
            || next.child_state != previous.child_state
            || next.routing_state != previous.routing_state
            || next.applied_cost != previous.applied_cost
            || next.last_error != previous.last_error;

        let due = force
            || previous
                .last_check
                .map_or(true, |last| now < last || now - last >= PING_INTERVAL_SECS);

        if !(significant || due) {
            continue;
        }

        // The tunnel may have been deleted while it was being checked; that is not an error.
        if let Err(e) = OverlayRepository::save_status(pool, &next).await {
            eprintln!(
                "overlay: could not save the status of '{}': {}",
                tunnel.name, e
            );
            continue;
        }

        if state_changed {
            result.changed += 1;

            println!(
                "overlay: tunnel '{}' is now {}{}",
                tunnel.name,
                next.state,
                match (&next.last_error, next.state.as_str()) {
                    (Some(error), "down") => format!(" - {}", error),
                    _ => String::new(),
                }
            );
        }
    }

    Ok(result)
}

/// Looks at every enabled tunnel right now and pings all of them (for the "test tunnels"
/// button). Does nothing while the overlay is switched off. It never changes an OSPF cost,
/// because one measurement is not enough for that.
pub async fn check_now(pool: &SqlitePool) -> Result<RoundResult, String> {
    let mut state = MonitorState::default();

    round_with(&SystemBackend, pool, &mut state, now(), true, real_ping).await
}

/// Starts the background monitor. Never blocks the caller.
pub fn spawn(pool: SqlitePool) {
    tokio::spawn(async move {
        let mut state = MonitorState::default();
        let mut last_error = String::new();

        loop {
            tokio::time::sleep(TICK).await;

            match round_with(&SystemBackend, &pool, &mut state, now(), false, real_ping).await {
                Ok(_) => last_error.clear(),
                Err(e) => {
                    // Print a problem once, not every round.
                    if e != last_error {
                        eprintln!("overlay: could not check the tunnels: {}", e);
                        last_error = e;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::init::initialize_database;
    use crate::services::overlay_service::OverlayService;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::{Arc, Mutex as StdMutex};

    // ------------------------------------------------------------ sample texts

    fn sa_text(name: &str, secs: i64, bytes_in: i64, bytes_out: i64) -> String {
        format!(
            "{name}: #1, ESTABLISHED, IKEv2, 7a1b2c3d4e5f6071_i* 1122334455667788_r\n\
             \x20 local  'branch' @ 192.168.1.5[4500]\n\
             \x20 remote 'hq' @ 203.0.113.11[4500]\n\
             \x20 AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384\n\
             \x20 established {secs}s ago, rekeying in 13957s\n\
             \x20 {name}: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256/ECP_384\n\
             \x20   installed {secs}s ago, rekeying in 3095s, expires in 3629s\n\
             \x20   in  cc5a8a65, {bytes_in:>6} bytes,     5 packets\n\
             \x20   out ce7a7e0f, {bytes_out:>6} bytes,     7 packets\n\
             \x20   local  0.0.0.0/0\n\
             \x20   remote 0.0.0.0/0\n",
            name = name,
            secs = secs,
            bytes_in = bytes_in,
            bytes_out = bytes_out
        )
    }

    fn ospf_json(entries: &[(&str, &str)]) -> String {
        let mut neighbors = serde_json::Map::new();

        for (index, (interface, state)) in entries.iter().enumerate() {
            neighbors.insert(
                format!("10.255.{}.2", index + 1),
                serde_json::json!([{
                    "converged": state,
                    "ifaceName": format!("{}:10.255.{}.1", interface, index + 1),
                }]),
            );
        }

        serde_json::json!({ "neighbors": neighbors }).to_string()
    }

    // ------------------------------------------------------------ parsing the SAs

    #[test]
    fn an_established_tunnel_is_read_with_uptime_and_bytes() {
        let sas = parse_sas(&sa_text("iqsoft-t1", 331, 1234, 5678));

        let info = sas.get("iqsoft-t1").unwrap();
        assert_eq!(info.ike, IkeKind::Established);
        assert_eq!(info.established_secs, Some(331));
        assert!(info.child_installed);
        assert_eq!(info.bytes_in, Some(1234));
        assert_eq!(info.bytes_out, Some(5678));
    }

    #[test]
    fn a_tunnel_that_is_still_negotiating_has_no_child() {
        let text = "iqsoft-t2: #1, CONNECTING, IKEv2, 7a1b_i* 0000_r\n  local  '%any'\n  remote '%any'\n";

        let info = parse_sas(text).remove("iqsoft-t2").unwrap();

        assert_eq!(info.ike, IkeKind::Connecting);
        assert!(!info.child_installed);
        assert_eq!(info.bytes_in, None);
    }

    #[test]
    fn several_tunnels_are_told_apart() {
        let text = format!(
            "{}{}",
            sa_text("iqsoft-t1", 10, 1, 2),
            sa_text("iqsoft-t7", 20, 3, 4)
        );

        let sas = parse_sas(&text);

        assert_eq!(sas.len(), 2);
        assert_eq!(sas["iqsoft-t1"].bytes_in, Some(1));
        assert_eq!(sas["iqsoft-t7"].bytes_out, Some(4));
        assert_eq!(sas["iqsoft-t7"].established_secs, Some(20));
    }

    #[test]
    fn the_established_session_wins_over_a_second_one() {
        let text = format!(
            "iqsoft-t1: #2, CONNECTING, IKEv2, aaaa_i* 0000_r\n{}",
            sa_text("iqsoft-t1", 50, 10, 20)
        );

        let info = parse_sas(&text).remove("iqsoft-t1").unwrap();

        assert_eq!(info.ike, IkeKind::Established);
        assert_eq!(info.bytes_in, Some(10));

        // and in the other order, the later established one replaces the earlier one
        let text = format!(
            "iqsoft-t1: #1, CONNECTING, IKEv2, aaaa_i* 0000_r\n{}",
            sa_text("iqsoft-t1", 50, 10, 20)
        );
        assert_eq!(parse_sas(&text)["iqsoft-t1"].ike, IkeKind::Established);
    }

    #[test]
    fn the_bytes_of_several_child_sas_add_up() {
        let text = "iqsoft-t1: #1, ESTABLISHED, IKEv2, a_i* b_r\n\
                    \x20 established 10s ago, rekeying in 100s\n\
                    \x20 iqsoft-t1: #1, reqid 1, INSTALLED, TUNNEL, ESP:X\n\
                    \x20   in  aa, 100 bytes, 1 packets\n\
                    \x20   out bb, 200 bytes, 1 packets\n\
                    \x20 iqsoft-t1: #2, reqid 1, REKEYING, TUNNEL, ESP:X\n\
                    \x20   in  cc, 10 bytes, 1 packets, 3s ago\n\
                    \x20   out dd, 20 bytes, 1 packets, 3s ago\n";

        let info = parse_sas(text).remove("iqsoft-t1").unwrap();

        assert_eq!(info.bytes_in, Some(110));
        assert_eq!(info.bytes_out, Some(220));
        assert!(info.child_installed);
    }

    #[test]
    fn a_deleting_session_does_not_count_as_up() {
        let text = "iqsoft-t1: #1, DELETING, IKEv2, a_i* b_r\n";

        assert_eq!(parse_sas(text)["iqsoft-t1"].ike, IkeKind::Down);
    }

    #[test]
    fn no_output_means_no_tunnels() {
        assert!(parse_sas("").is_empty());
        assert!(parse_sas("\n\n").is_empty());
    }

    // --------------------------------------------------------- parsing the routing

    #[test]
    fn neighbour_states_are_read_per_interface() {
        let json = ospf_json(&[("xfrm1", "Full"), ("xfrm2", "Init"), ("xfrm3", "Down")]);

        let found = parse_ospf_neighbors(&json).unwrap();

        assert_eq!(found["xfrm1"], "full");
        assert_eq!(found["xfrm2"], "forming");
        assert_eq!(found["xfrm3"], "down");
    }

    #[test]
    fn older_key_names_and_a_single_object_are_understood() {
        let json = r#"{"neighbors":{"10.255.1.2":{"nbrState":"Full/-","interfaceName":"xfrm1"}}}"#;

        assert_eq!(parse_ospf_neighbors(json).unwrap()["xfrm1"], "full");
    }

    #[test]
    fn the_best_neighbour_on_an_interface_wins() {
        let json = r#"{"neighbors":{
            "1.1.1.1":[{"converged":"Init","ifaceName":"xfrm1:10.0.0.1"}],
            "2.2.2.2":[{"converged":"Full","ifaceName":"xfrm1:10.0.0.1"}]}}"#;

        assert_eq!(parse_ospf_neighbors(json).unwrap()["xfrm1"], "full");
    }

    #[test]
    fn a_missing_neighbour_list_is_not_an_error() {
        assert!(parse_ospf_neighbors("").unwrap().is_empty());
        assert!(parse_ospf_neighbors("{}").unwrap().is_empty());
        assert!(parse_ospf_neighbors(r#"{"neighbors":{}}"#).unwrap().is_empty());
    }

    #[test]
    fn an_answer_that_is_not_json_is_an_error() {
        let err = parse_ospf_neighbors("% OSPF instance not found").unwrap_err();

        assert!(err.contains("OSPF instance not found"), "{}", err);
    }

    // ----------------------------------------------------------------- the status

    fn carrying() -> Observation {
        Observation {
            ike: "established",
            child: "installed",
            routing: "full",
            uptime_secs: Some(120),
            bytes_in: Some(1234),
            bytes_out: Some(5678),
            ping: None,
            error: None,
        }
    }

    fn with_ping(mut observation: Observation, ping: ProbeOutcome) -> Observation {
        observation.ping = Some(ping);
        observation
    }

    fn good() -> ProbeOutcome {
        ProbeOutcome {
            success: true,
            latency_ms: Some(12.5),
            jitter_ms: Some(0.9),
            loss_pct: 0,
            error: None,
        }
    }

    fn bad() -> ProbeOutcome {
        ProbeOutcome::failure("No reply from the probe target")
    }

    fn status_in(state: &str) -> OverlayTunnelStatus {
        let mut status = blank_status(1);
        status.state = state.to_string();
        status.child_state = "installed".to_string();
        status
    }

    #[test]
    fn a_tunnel_without_a_child_sa_is_down_at_once() {
        let observation = observe_tunnel(None, false, None, false, true);

        let next = next_status(&status_in("up"), &observation, 100);

        assert_eq!(next.state, "down");
        assert_eq!(next.child_state, "down");
        assert_eq!(next.last_error.as_deref(), Some(NOT_ESTABLISHED));
        assert_eq!(next.last_change, Some(100));
        assert_eq!(next.latency_ms, None);
        assert_eq!(next.jitter_ms, None);
    }

    #[test]
    fn the_jitter_follows_the_latest_probe() {
        let mut up = status_in("up");
        up.jitter_ms = Some(4.0);

        let after_good = next_status(&up, &with_ping(carrying(), good()), 100);
        assert_eq!(after_good.jitter_ms, Some(0.9));

        let after_failure = next_status(&after_good, &with_ping(carrying(), bad()), 105);
        assert_eq!(after_failure.jitter_ms, None);
    }

    #[test]
    fn a_tunnel_that_is_negotiating_says_so() {
        let sa = SaInfo {
            ike: IkeKind::Connecting,
            ..Default::default()
        };
        let observation = observe_tunnel(Some(&sa), false, None, false, true);

        let next = next_status(&blank_status(1), &observation, 100);

        assert_eq!(next.state, "down");
        assert_eq!(next.ike_state, "connecting");
        assert_eq!(next.last_error.as_deref(), Some(NEGOTIATING));
    }

    #[test]
    fn a_tunnel_that_was_never_applied_or_whose_service_is_off_says_so() {
        let sa = SaInfo {
            ike: IkeKind::Established,
            child_installed: true,
            ..Default::default()
        };

        let not_applied = observe_tunnel(Some(&sa), false, Some("full"), false, false);
        assert_eq!(not_applied.child, "down");
        assert_eq!(not_applied.error.as_deref(), Some(NOT_APPLIED));

        let service_off = observe_tunnel(Some(&sa), true, Some("full"), false, true);
        assert_eq!(service_off.child, "down");
        assert_eq!(service_off.error.as_deref(), Some(SERVICE_DOWN));
    }

    #[test]
    fn the_first_good_probe_brings_an_unknown_tunnel_up() {
        let next = next_status(
            &blank_status(1),
            &with_ping(carrying(), good()),
            100,
        );

        assert_eq!(next.state, "up");
        assert_eq!(next.latency_ms, Some(12.5));
        assert_eq!(next.jitter_ms, Some(0.9));
        assert_eq!(next.loss_pct, Some(0));
        assert_eq!(next.uptime_secs, Some(120));
        assert_eq!(next.bytes_in, Some(1234));
        assert_eq!(next.last_error, None);
        assert_eq!(next.last_change, Some(100));
    }

    #[test]
    fn one_lost_probe_does_not_take_a_tunnel_down() {
        let mut status = status_in("up");

        for round in 1..FAIL_THRESHOLD {
            status = next_status(&status, &with_ping(carrying(), bad()), 100 + round);
            assert_eq!(status.state, "up", "round {}", round);
        }

        status = next_status(&status, &with_ping(carrying(), bad()), 200);
        assert_eq!(status.state, "down");
        assert_eq!(status.last_change, Some(200));
    }

    #[test]
    fn a_good_probe_in_between_starts_the_count_again() {
        let mut status = status_in("up");

        status = next_status(&status, &with_ping(carrying(), bad()), 1);
        status = next_status(&status, &with_ping(carrying(), bad()), 2);
        status = next_status(&status, &with_ping(carrying(), good()), 3);
        status = next_status(&status, &with_ping(carrying(), bad()), 4);
        status = next_status(&status, &with_ping(carrying(), bad()), 5);

        assert_eq!(status.state, "up");
    }

    #[test]
    fn a_down_tunnel_needs_several_good_probes_to_come_back() {
        let mut status = status_in("down");

        status = next_status(&status, &with_ping(carrying(), good()), 1);
        assert_eq!(status.state, "down");

        status = next_status(&status, &with_ping(carrying(), good()), 2);
        assert_eq!(status.state, "up");
    }

    #[test]
    fn a_round_without_a_probe_keeps_the_verdict_and_the_numbers() {
        let mut previous = status_in("up");
        previous.latency_ms = Some(30.0);
        previous.loss_pct = Some(0);

        let next = next_status(&previous, &carrying(), 100);

        assert_eq!(next.state, "up");
        assert_eq!(next.latency_ms, Some(30.0));
        assert_eq!(next.loss_pct, Some(0));
        assert_eq!(next.last_change, None);
        // but the live counters are fresh
        assert_eq!(next.bytes_in, Some(1234));
        assert_eq!(next.routing_state, "full");
    }

    #[test]
    fn a_tunnel_that_has_a_child_sa_but_no_neighbour_yet_is_forming() {
        let sa = SaInfo {
            ike: IkeKind::Established,
            child_installed: true,
            ..Default::default()
        };

        let observation = observe_tunnel(Some(&sa), false, None, false, true);
        assert_eq!(observation.routing, "forming");

        let observation = observe_tunnel(Some(&sa), false, None, true, true);
        assert_eq!(observation.routing, "down");

        let observation = observe_tunnel(Some(&sa), false, Some("full"), false, true);
        assert_eq!(observation.routing, "full");
    }

    #[test]
    fn pings_are_spaced_but_a_new_child_sa_is_pinged_at_once() {
        let up = status_in("up");

        assert!(ping_due(&up, None, 100, false));
        assert!(!ping_due(&up, Some(100), 102, false));
        assert!(ping_due(&up, Some(100), 105, false));
        // the clock jumped back
        assert!(ping_due(&up, Some(100), 50, false));
        // forced
        assert!(ping_due(&up, Some(100), 101, true));
        // the child SA was not there at the last look
        assert!(ping_due(&blank_status(1), Some(100), 101, false));
    }

    // ------------------------------------------------------------------ the cost

    #[test]
    fn loss_and_latency_fall_into_bands() {
        assert_eq!(loss_band(0.0), 0);
        assert_eq!(loss_band(1.9), 0);
        assert_eq!(loss_band(2.0), 1);
        assert_eq!(loss_band(4.9), 1);
        assert_eq!(loss_band(5.0), 2);
        assert_eq!(loss_band(14.9), 2);
        assert_eq!(loss_band(15.0), 3);
        assert_eq!(loss_band(100.0), 3);

        assert_eq!(latency_band(20.0), 0);
        assert_eq!(latency_band(99.9), 0);
        assert_eq!(latency_band(100.0), 1);
        assert_eq!(latency_band(250.0), 2);
        assert_eq!(latency_band(500.0), 3);
    }

    #[test]
    fn the_cost_is_the_configured_cost_times_the_band_factor() {
        assert_eq!(cost_for(10, 0), 10);
        assert_eq!(cost_for(10, 1), 20);
        assert_eq!(cost_for(10, 2), 40);
        assert_eq!(cost_for(10, 3), 100);
        // a band number that does not exist is the worst one
        assert_eq!(cost_for(10, 9), 100);
    }

    #[test]
    fn the_cost_stays_inside_what_ospf_accepts() {
        assert_eq!(cost_for(60000, 3), MAX_OSPF_COST);
        assert_eq!(cost_for(i64::MAX, 3), MAX_OSPF_COST);
        assert_eq!(cost_for(1, 0), MIN_OSPF_COST);
    }

    #[test]
    fn the_band_comes_from_the_average_of_the_window() {
        let mut window: VecDeque<Sample> = VecDeque::new();

        for loss in [0, 0, 0, 0, 100] {
            window.push_back(Sample {
                loss_pct: loss,
                latency_ms: Some(20.0),
                jitter_ms: None,
            });
        }
        // 20% average loss
        assert_eq!(measured_band(&window), 3);

        // the worse of loss and latency counts
        let slow: VecDeque<Sample> = (0..4)
            .map(|_| Sample {
                loss_pct: 0,
                latency_ms: Some(300.0),
                jitter_ms: None,
            })
            .collect();
        assert_eq!(measured_band(&slow), 2);

        // failed probes have no latency; the loss alone decides
        let dead: VecDeque<Sample> = (0..4)
            .map(|_| Sample {
                loss_pct: 100,
                latency_ms: None,
                jitter_ms: None,
            })
            .collect();
        assert_eq!(measured_band(&dead), 3);

        assert_eq!(measured_band(&VecDeque::new()), 0);
    }

    #[test]
    fn the_jitter_bands_start_at_thirty_milliseconds() {
        assert_eq!(jitter_band(0.0), 0);
        assert_eq!(jitter_band(29.9), 0);
        assert_eq!(jitter_band(30.0), 1);
        assert_eq!(jitter_band(74.9), 1);
        assert_eq!(jitter_band(75.0), 2);
        assert_eq!(jitter_band(149.9), 2);
        assert_eq!(jitter_band(150.0), 3);
    }

    #[test]
    fn a_shaky_but_fast_and_clean_tunnel_gets_a_worse_band() {
        let shaky: VecDeque<Sample> = (0..4)
            .map(|_| Sample {
                loss_pct: 0,
                latency_ms: Some(20.0),
                jitter_ms: Some(90.0),
            })
            .collect();
        assert_eq!(measured_band(&shaky), 2);

        let steady: VecDeque<Sample> = (0..4)
            .map(|_| Sample {
                loss_pct: 0,
                latency_ms: Some(20.0),
                jitter_ms: Some(1.0),
            })
            .collect();
        assert_eq!(measured_band(&steady), 0);

        // loss and latency still count when they are worse than the jitter
        let slow: VecDeque<Sample> = (0..4)
            .map(|_| Sample {
                loss_pct: 0,
                latency_ms: Some(300.0),
                jitter_ms: Some(40.0),
            })
            .collect();
        assert_eq!(measured_band(&slow), 2);

        // probes without a jitter figure are ignored, not counted as zero
        let mixed: VecDeque<Sample> = [None, Some(100.0), None, Some(100.0)]
            .into_iter()
            .map(|jitter_ms| Sample {
                loss_pct: 0,
                latency_ms: Some(20.0),
                jitter_ms,
            })
            .collect();
        assert_eq!(measured_band(&mixed), 2);
    }

    #[test]
    fn a_worse_band_is_applied_after_two_rounds_in_a_row() {
        let mut tracker = CostTracker::default();

        assert_eq!(tracker.observe(2), None);
        assert_eq!(tracker.observe(2), Some(2));
        assert_eq!(tracker.applied, 2);

        // and now it is the normal state
        assert_eq!(tracker.observe(2), None);
    }

    #[test]
    fn one_bad_round_between_good_ones_changes_nothing() {
        let mut tracker = CostTracker::default();

        assert_eq!(tracker.observe(3), None);
        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.observe(3), None);
        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.applied, 0);
    }

    #[test]
    fn a_worse_streak_moves_to_the_mildest_band_seen() {
        let mut tracker = CostTracker::default();

        assert_eq!(tracker.observe(3), None);
        assert_eq!(tracker.observe(1), Some(1));
    }

    #[test]
    fn recovery_takes_four_rounds_and_stops_at_the_strictest_band_seen() {
        let mut tracker = CostTracker::default();
        tracker.observe(3);
        tracker.observe(3);
        assert_eq!(tracker.applied, 3);

        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.observe(2), None);
        assert_eq!(tracker.observe(0), None);
        // the worst of the improving rounds (2) is where it settles
        assert_eq!(tracker.observe(1), Some(2));
        assert_eq!(tracker.applied, 2);
    }

    #[test]
    fn a_round_in_the_applied_band_starts_a_recovery_over() {
        let mut tracker = CostTracker::default();
        tracker.observe(3);
        tracker.observe(3);

        tracker.observe(0);
        tracker.observe(0);
        tracker.observe(0);
        // back in the applied band
        assert_eq!(tracker.observe(3), None);

        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.observe(0), None);
        assert_eq!(tracker.observe(0), Some(0));
    }

    // ------------------------------------------------------------ full rounds

    struct FakeBackend {
        existing: Vec<String>,
        sas: StdMutex<Result<String, String>>,
        neighbors: StdMutex<Result<String, String>>,
        costs: StdMutex<Vec<(String, i64)>>,
        cost_failures: StdMutex<usize>,
    }

    impl Backend for FakeBackend {
        fn interface_exists(&self, name: &str) -> bool {
            self.existing.iter().any(|i| i == name)
        }

        async fn list_sas(&self) -> Result<String, String> {
            self.sas.lock().unwrap().clone()
        }

        async fn ospf_neighbors(&self) -> Result<String, String> {
            self.neighbors.lock().unwrap().clone()
        }

        async fn set_ospf_cost(&self, interface: &str, cost: i64) -> Result<(), String> {
            let mut failures = self.cost_failures.lock().unwrap();

            if *failures > 0 {
                *failures -= 1;
                return Err("vtysh failed on purpose".to_string());
            }

            self.costs.lock().unwrap().push((interface.to_string(), cost));
            Ok(())
        }
    }

    type PingLog = Arc<StdMutex<Vec<(String, String)>>>;

    /// A pinger that never touches the network: it answers as told and writes down which
    /// interface and target it was asked about.
    fn scripted(
        outcome: Arc<StdMutex<ProbeOutcome>>,
        log: PingLog,
    ) -> impl Fn(String, String, i64) -> std::future::Ready<ProbeOutcome> + Clone + Send + 'static
    {
        move |interface: String, target: String, _timeout: i64| {
            log.lock().unwrap().push((interface, target));
            std::future::ready(outcome.lock().unwrap().clone())
        }
    }

    struct Rig {
        pool: SqlitePool,
        fake: FakeBackend,
        state: MonitorState,
        outcome: Arc<StdMutex<ProbeOutcome>>,
        pings: PingLog,
    }

    impl Rig {
        /// Two tunnels (ids 1 and 2), overlay on, both healthy.
        async fn new() -> Rig {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .unwrap();
            initialize_database(&pool).await.unwrap();

            for (name, iface) in [("wan1", "eth0"), ("wan2", "eth1")] {
                sqlx::query(
                    "INSERT INTO sdwan_links (name, interface_name, gateway) VALUES (?, ?, '192.168.1.1')",
                )
                .bind(name)
                .bind(iface)
                .execute(&pool)
                .await
                .unwrap();
            }

            for (n, name, link) in [(1i64, "hq", 1i64), (2, "dr", 2)] {
                let mut t: OverlayTunnel = serde_json::from_str(
                    r#"{"name":"hq","link_id":1,"remote_address":"203.0.113.10",
                        "inner_local":"10.255.0.1/30","inner_remote":"10.255.0.2"}"#,
                )
                .unwrap();
                t.name = name.to_string();
                t.link_id = link;
                t.remote_address = format!("203.0.113.{}", 10 + n);
                t.inner_local = format!("10.255.{}.1/30", n);
                t.inner_remote = format!("10.255.{}.2", n);
                t.psk = Some("a-long-enough-secret".to_string());
                OverlayService::add_tunnel(&pool, t).await.unwrap();
            }

            let mut settings = OverlayService::get_settings(&pool).await.unwrap();
            settings.router_id = Some("10.0.0.1".into());
            OverlayService::save_settings(&pool, settings).await.unwrap();
            OverlayService::set_enabled(&pool, true).await.unwrap();

            let sas = format!(
                "{}{}",
                sa_text("iqsoft-t1", 120, 1234, 5678),
                sa_text("iqsoft-t2", 60, 10, 20)
            );

            Rig {
                pool,
                fake: FakeBackend {
                    existing: vec!["xfrm1".to_string(), "xfrm2".to_string()],
                    sas: StdMutex::new(Ok(sas)),
                    neighbors: StdMutex::new(Ok(ospf_json(&[("xfrm1", "Full"), ("xfrm2", "Full")]))),
                    costs: Default::default(),
                    cost_failures: StdMutex::new(0),
                },
                state: MonitorState::default(),
                outcome: Arc::new(StdMutex::new(good())),
                pings: Default::default(),
            }
        }

        async fn round(&mut self, now: i64) -> RoundResult {
            round_with(
                &self.fake,
                &self.pool,
                &mut self.state,
                now,
                false,
                scripted(self.outcome.clone(), self.pings.clone()),
            )
            .await
            .unwrap()
        }

        async fn forced_round(&mut self, now: i64) -> RoundResult {
            round_with(
                &self.fake,
                &self.pool,
                &mut self.state,
                now,
                true,
                scripted(self.outcome.clone(), self.pings.clone()),
            )
            .await
            .unwrap()
        }

        async fn status(&self, id: i64) -> OverlayTunnelStatus {
            OverlayRepository::get_status(&self.pool, id).await.unwrap().unwrap()
        }

        fn set_ping(&self, outcome: ProbeOutcome) {
            *self.outcome.lock().unwrap() = outcome;
        }

        fn ping_count(&self) -> usize {
            self.pings.lock().unwrap().len()
        }

        fn costs_of(&self, interface: &str) -> Vec<i64> {
            self.fake
                .costs
                .lock()
                .unwrap()
                .iter()
                .filter(|(i, _)| i == interface)
                .map(|(_, c)| *c)
                .collect()
        }
    }

    fn lossy(loss_pct: i64) -> ProbeOutcome {
        ProbeOutcome {
            success: true,
            latency_ms: Some(20.0),
            jitter_ms: None,
            loss_pct,
            error: None,
        }
    }

    #[tokio::test]
    async fn healthy_tunnels_are_saved_as_up_with_everything_filled_in() {
        let mut rig = Rig::new().await;
        *rig.fake.neighbors.lock().unwrap() =
            Ok(ospf_json(&[("xfrm1", "Full"), ("xfrm2", "Init")]));

        let result = rig.round(1000).await;

        assert_eq!(result.checked, 2);
        assert_eq!(result.changed, 2);
        assert_eq!(result.cost_changes, 0);

        let one = rig.status(1).await;
        assert_eq!(one.state, "up");
        assert_eq!(one.ike_state, "established");
        assert_eq!(one.child_state, "installed");
        assert_eq!(one.routing_state, "full");
        assert_eq!(one.uptime_secs, Some(120));
        assert_eq!(one.bytes_in, Some(1234));
        assert_eq!(one.bytes_out, Some(5678));
        assert_eq!(one.latency_ms, Some(12.5));
        assert_eq!(one.jitter_ms, Some(0.9));
        assert_eq!(one.loss_pct, Some(0));
        assert_eq!(one.applied_cost, Some(10));
        assert_eq!(one.last_check, Some(1000));
        assert_eq!(one.last_error, None);

        let two = rig.status(2).await;
        assert_eq!(two.state, "up");
        assert_eq!(two.routing_state, "forming");
        assert_eq!(two.uptime_secs, Some(60));
    }

    #[tokio::test]
    async fn each_tunnel_is_pinged_through_its_own_interface_at_its_far_end() {
        let mut rig = Rig::new().await;

        rig.round(1000).await;

        let mut pings = rig.pings.lock().unwrap().clone();
        pings.sort();
        assert_eq!(
            pings,
            vec![
                ("xfrm1".to_string(), "10.255.1.2".to_string()),
                ("xfrm2".to_string(), "10.255.2.2".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn pings_are_spaced_out_between_rounds() {
        let mut rig = Rig::new().await;

        rig.round(1000).await;
        assert_eq!(rig.ping_count(), 2);

        rig.round(1002).await;
        assert_eq!(rig.ping_count(), 2);

        rig.round(1005).await;
        assert_eq!(rig.ping_count(), 4);
    }

    #[tokio::test]
    async fn a_forced_round_pings_every_tunnel_every_time() {
        let mut rig = Rig::new().await;

        rig.forced_round(1000).await;
        rig.forced_round(1001).await;

        assert_eq!(rig.ping_count(), 4);
    }

    #[tokio::test]
    async fn a_change_is_saved_at_once_even_between_pings() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;
        assert_eq!(rig.status(1).await.routing_state, "full");

        // the routing neighbour disappears two seconds later
        *rig.fake.neighbors.lock().unwrap() = Ok(ospf_json(&[("xfrm2", "Full")]));
        rig.round(1002).await;

        let one = rig.status(1).await;
        assert_eq!(one.routing_state, "forming");
        assert_eq!(one.last_check, Some(1002));
        // nothing else changed: no new ping
        assert_eq!(rig.ping_count(), 2);
    }

    #[tokio::test]
    async fn a_round_with_nothing_new_writes_nothing() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;

        rig.round(1002).await;

        // not due and nothing changed: the saved check time is still the old one
        assert_eq!(rig.status(1).await.last_check, Some(1000));
    }

    #[tokio::test]
    async fn a_tunnel_that_was_never_applied_is_down_with_a_reason() {
        let mut rig = Rig::new().await;
        rig.fake.existing = vec!["xfrm2".to_string()];

        rig.round(1000).await;

        let one = rig.status(1).await;
        assert_eq!(one.state, "down");
        assert!(one.last_error.unwrap().contains("Not applied yet"));
        assert_eq!(rig.status(2).await.state, "up");
        // nothing to ping on a tunnel that does not exist
        assert_eq!(rig.ping_count(), 1);
    }

    #[tokio::test]
    async fn a_stopped_tunnel_service_takes_every_tunnel_down() {
        let mut rig = Rig::new().await;
        *rig.fake.sas.lock().unwrap() = Err("daemon not running".to_string());

        rig.round(1000).await;

        for id in [1, 2] {
            let status = rig.status(id).await;
            assert_eq!(status.state, "down");
            assert!(status.last_error.unwrap().contains("not running"));
            assert_eq!(status.ike_state, "down");
        }
        assert_eq!(rig.ping_count(), 0);
    }

    #[tokio::test]
    async fn a_stopped_routing_service_only_marks_the_routing_down() {
        let mut rig = Rig::new().await;
        *rig.fake.neighbors.lock().unwrap() = Err("vtysh failed".to_string());

        rig.round(1000).await;

        let one = rig.status(1).await;
        assert_eq!(one.state, "up");
        assert_eq!(one.routing_state, "down");
    }

    #[tokio::test]
    async fn nothing_happens_while_the_overlay_is_off() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;
        assert!(!rig.state.tunnels.is_empty());

        OverlayService::set_enabled(&rig.pool, false).await.unwrap();
        let result = rig.round(1100).await;

        assert_eq!(result, RoundResult::default());
        assert!(rig.state.tunnels.is_empty());
        assert_eq!(rig.ping_count(), 2);
        assert_eq!(rig.status(1).await.last_check, Some(1000));
    }

    #[tokio::test]
    async fn disabled_tunnels_are_left_alone() {
        let mut rig = Rig::new().await;

        let mut t = OverlayRepository::get_tunnel(&rig.pool, 2).await.unwrap().unwrap();
        t.enabled = false;
        OverlayService::update_tunnel(&rig.pool, 2, t).await.unwrap();

        let result = rig.round(1000).await;

        assert_eq!(result.checked, 1);
        assert_eq!(rig.ping_count(), 1);
        let untouched = rig.status(2).await;
        assert_eq!(untouched.state, "unknown");
        assert_eq!(untouched.last_check, None);
    }


    #[tokio::test]
    async fn a_failing_ping_takes_a_tunnel_down_after_three_rounds_and_two_good_ones_bring_it_back() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;
        assert_eq!(rig.status(1).await.state, "up");

        rig.set_ping(bad());

        rig.round(1005).await;
        assert_eq!(rig.status(1).await.state, "up");
        rig.round(1010).await;
        assert_eq!(rig.status(1).await.state, "up");

        let result = rig.round(1015).await;
        assert!(result.changed >= 1);

        let down = rig.status(1).await;
        assert_eq!(down.state, "down");
        assert_eq!(down.last_error.as_deref(), Some("No reply from the probe target"));

        rig.set_ping(good());
        rig.round(1020).await;
        assert_eq!(rig.status(1).await.state, "down");
        rig.round(1025).await;
        assert_eq!(rig.status(1).await.state, "up");
    }

    // ------------------------------------------------------------ cost in a round

    #[tokio::test]
    async fn bad_quality_raises_the_cost_after_a_few_rounds() {
        let mut rig = Rig::new().await;
        rig.set_ping(lossy(20));

        // 3 probes to judge, then 2 rounds in the worse band
        for step in 0..3 {
            rig.round(1000 + 5 * step).await;
            assert!(rig.costs_of("xfrm1").is_empty(), "step {}", step);
        }

        let result = rig.round(1015).await;

        assert_eq!(result.cost_changes, 2);
        assert_eq!(rig.costs_of("xfrm1"), vec![100]);
        assert_eq!(rig.costs_of("xfrm2"), vec![100]);
        assert_eq!(rig.status(1).await.applied_cost, Some(100));
    }

    #[tokio::test]
    async fn the_cost_comes_back_down_when_the_quality_does() {
        let mut rig = Rig::new().await;
        rig.set_ping(lossy(20));

        let mut now = 1000;
        for _ in 0..4 {
            rig.round(now).await;
            now += 5;
        }
        assert_eq!(rig.costs_of("xfrm1"), vec![100]);

        rig.set_ping(good());
        for _ in 0..40 {
            rig.round(now).await;
            now += 5;

            if rig.costs_of("xfrm1").last() == Some(&10) {
                break;
            }
        }

        let costs = rig.costs_of("xfrm1");
        assert_eq!(costs.first(), Some(&100));
        assert_eq!(costs.last(), Some(&10));
        // it steps down, never up, on the way back
        assert!(costs.windows(2).all(|pair| pair[1] < pair[0]), "{:?}", costs);
        assert_eq!(rig.status(1).await.applied_cost, Some(10));
    }

    #[tokio::test]
    async fn a_single_bad_probe_does_not_move_the_cost() {
        let mut rig = Rig::new().await;

        let mut now = 1000;
        for step in 0..12 {
            rig.set_ping(if step == 6 { lossy(100) } else { good() });
            rig.round(now).await;
            now += 5;
        }

        assert!(rig.costs_of("xfrm1").is_empty(), "{:?}", rig.costs_of("xfrm1"));
    }

    #[tokio::test]
    async fn a_cost_that_could_not_be_set_is_tried_again() {
        let mut rig = Rig::new().await;
        *rig.fake.cost_failures.lock().unwrap() = 1;
        rig.set_ping(lossy(20));

        let mut now = 1000;
        for _ in 0..12 {
            rig.round(now).await;
            now += 5;
        }

        // the first attempt (tunnel 1) failed, the retry worked
        assert_eq!(rig.costs_of("xfrm1"), vec![100]);
        assert_eq!(rig.costs_of("xfrm2"), vec![100]);
    }

    #[tokio::test]
    async fn a_raised_cost_is_sent_again_about_once_a_minute() {
        let mut rig = Rig::new().await;
        rig.set_ping(lossy(20));

        let mut now = 1000;
        for _ in 0..4 {
            rig.round(now).await;
            now += 5;
        }
        assert_eq!(rig.costs_of("xfrm1"), vec![100]);

        // the same quality for another two minutes
        for _ in 0..24 {
            rig.round(now).await;
            now += 5;
        }

        let costs = rig.costs_of("xfrm1");
        assert!(costs.len() >= 2, "{:?}", costs);
        assert!(costs.len() <= 4, "{:?}", costs);
        assert!(costs.iter().all(|c| *c == 100));
    }

    #[tokio::test]
    async fn a_tunnel_that_goes_down_forgets_its_measurements() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;
        assert!(!rig.state.tunnels[&1].window.is_empty());

        *rig.fake.sas.lock().unwrap() = Ok(sa_text("iqsoft-t2", 60, 10, 20));
        rig.round(1002).await;

        assert!(rig.state.tunnels[&1].window.is_empty());
        assert!(!rig.state.tunnels[&2].window.is_empty());
    }

    #[tokio::test]
    async fn deleted_tunnels_are_forgotten() {
        let mut rig = Rig::new().await;
        rig.round(1000).await;
        assert_eq!(rig.state.tunnels.len(), 2);

        OverlayService::delete_tunnel(&rig.pool, 2).await.unwrap();
        rig.round(1005).await;

        assert_eq!(rig.state.tunnels.len(), 1);
        assert!(rig.state.tunnels.contains_key(&1));
    }

    #[tokio::test]
    async fn the_configured_cost_is_the_base_of_the_raised_one() {
        let mut rig = Rig::new().await;

        let mut t = OverlayRepository::get_tunnel(&rig.pool, 1).await.unwrap().unwrap();
        t.ospf_cost = 50;
        OverlayService::update_tunnel(&rig.pool, 1, t).await.unwrap();

        rig.set_ping(lossy(20));
        let mut now = 1000;
        for _ in 0..4 {
            rig.round(now).await;
            now += 5;
        }

        assert_eq!(rig.costs_of("xfrm1"), vec![500]);
        assert_eq!(rig.costs_of("xfrm2"), vec![100]);
    }
}
