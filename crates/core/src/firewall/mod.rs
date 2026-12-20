pub mod linux_scripts;
pub mod mock;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::error::{DspError, Result};

/// Validates a Valve SDR PoP code before embedding it in OS firewall names, sets, or comments.
pub fn validate_pop_code(code: &str) -> Result<()> {
    let valid_len = (1..=16).contains(&code.len());
    let valid_chars = code
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if valid_len && valid_chars {
        Ok(())
    } else {
        Err(DspError::InvalidPopCode(code.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopBlock {
    pub pop_code: String,
    pub ips: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState {
    pub backend: String,
    pub is_elevated: bool,
    pub read_limited: bool,
    pub blocked_by_pop: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    pub incomplete_pops: BTreeSet<String>,
}

impl FirewallState {
    pub fn empty(backend: impl Into<String>, is_elevated: bool) -> Self {
        Self {
            backend: backend.into(),
            is_elevated,
            read_limited: false,
            blocked_by_pop: BTreeMap::new(),
            incomplete_pops: BTreeSet::new(),
        }
    }
}

pub trait FirewallBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn is_elevated(&self) -> bool;
    fn read_state(&self) -> Result<FirewallState>;
    fn read_state_privileged(&self) -> Result<FirewallState> {
        self.read_state()
    }
    fn apply_blocks(&self, blocks: &[PopBlock]) -> Result<FirewallState>;
    fn reset_all(&self) -> Result<FirewallState>;
    fn dry_run_commands(&self, blocks: &[PopBlock]) -> Vec<String>;
    fn dry_run_reset_commands(&self) -> Vec<String>;
}

pub fn default_backend() -> Box<dyn FirewallBackend> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsFirewallBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxFirewallBackend::detect())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Box::new(mock::MockFirewall::new("unsupported-os-mock"))
    }
}

/// Parses Windows Firewall `INetFwRule::RemoteAddresses` back into normalized IPv4 addresses.
///
/// Handles:
/// - Plain IPv4 (`162.254.192.88`)
/// - Full host mask (`162.254.192.88/255.255.255.255`)
/// - CIDR /32 (`162.254.192.88/32`)
/// - Degenerate range (`162.254.192.88-162.254.192.88`)
/// - Ignores wildcard `*` and non-IPv4 tokens
pub fn parse_windows_remote_addresses(raw: &str) -> BTreeSet<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for token in raw.split(',') {
        let t = token.trim();
        if t.is_empty() || t == "*" {
            continue;
        }
        if let Some(ip_part) = t.strip_suffix("/255.255.255.255") {
            if let Ok(ip) = ip_part.trim().parse::<Ipv4Addr>() {
                ips.insert(ip);
            }
            continue;
        }
        if let Some(ip_part) = t.strip_suffix("/32") {
            if let Ok(ip) = ip_part.trim().parse::<Ipv4Addr>() {
                ips.insert(ip);
            }
            continue;
        }
        if let Some((start, end)) = t.split_once('-') {
            if let (Ok(a), Ok(b)) = (
                start.trim().parse::<Ipv4Addr>(),
                end.trim().parse::<Ipv4Addr>(),
            ) {
                if a == b {
                    ips.insert(a);
                }
            }
            continue;
        }
        if let Ok(ip) = t.parse::<Ipv4Addr>() {
            ips.insert(ip);
        }
    }
    ips
}
