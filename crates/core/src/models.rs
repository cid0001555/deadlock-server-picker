use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::firewall::PopBlock;

pub const APPID_DEADLOCK: u32 = 1422450;
pub const APPID_CS2: u32 = 730;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GamePreset {
    Deadlock,
    Cs2,
    Custom(u32),
}

impl GamePreset {
    pub fn appid(self) -> u32 {
        match self {
            GamePreset::Deadlock => APPID_DEADLOCK,
            GamePreset::Cs2 => APPID_CS2,
            GamePreset::Custom(id) => id,
        }
    }

    pub fn from_appid(appid: u32) -> Self {
        match appid {
            APPID_DEADLOCK => GamePreset::Deadlock,
            APPID_CS2 => GamePreset::Cs2,
            other => GamePreset::Custom(other),
        }
    }

    pub fn display_name(self) -> String {
        match self {
            GamePreset::Deadlock => "Deadlock".to_string(),
            GamePreset::Cs2 => "CS2".to_string(),
            GamePreset::Custom(id) => format!("App {id}"),
        }
    }

    pub fn parse_cli(input: &str) -> Option<Self> {
        let trimmed = input.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "deadlock" | "dl" => Some(GamePreset::Deadlock),
            "cs2" | "csgo" => Some(GamePreset::Cs2),
            other => other.parse::<u32>().ok().map(GamePreset::from_appid),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Region {
    NorthAmerica,
    SouthAmerica,
    Europe,
    Asia,
    Oceania,
    MiddleEast,
    Africa,
}

impl Region {
    pub const ALL: [Region; 7] = [
        Region::NorthAmerica,
        Region::SouthAmerica,
        Region::Europe,
        Region::Asia,
        Region::Oceania,
        Region::MiddleEast,
        Region::Africa,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Region::NorthAmerica => "North America",
            Region::SouthAmerica => "South America",
            Region::Europe => "Europe",
            Region::Asia => "Asia",
            Region::Oceania => "Oceania",
            Region::MiddleEast => "Middle East",
            Region::Africa => "Africa",
        }
    }

    pub fn short_code(self) -> &'static str {
        match self {
            Region::NorthAmerica => "na",
            Region::SouthAmerica => "sa",
            Region::Europe => "eu",
            Region::Asia => "as",
            Region::Oceania => "oc",
            Region::MiddleEast => "me",
            Region::Africa => "af",
        }
    }

    pub fn parse_cli(input: &str) -> Option<Self> {
        let norm = input.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        match norm.as_str() {
            "na" | "north-america" | "northamerica" => Some(Region::NorthAmerica),
            "sa" | "south-america" | "southamerica" => Some(Region::SouthAmerica),
            "eu" | "europe" => Some(Region::Europe),
            "as" | "asia" => Some(Region::Asia),
            "oc" | "oce" | "oceania" | "au" | "australia" => Some(Region::Oceania),
            "me" | "middle-east" | "middleeast" => Some(Region::MiddleEast),
            "af" | "africa" => Some(Region::Africa),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub ipv4: Ipv4Addr,
    pub port_range: Option<[u16; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHint {
    pub relay_pop: String,
    pub typical_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PopInfo {
    pub code: String,
    pub desc: String,
    pub region: Region,
    pub geo: Option<[f64; 2]>,
    pub relays: Vec<RelayInfo>,
    pub route_hints: Vec<RouteHint>,
}

impl PopInfo {
    pub fn is_blockable(&self) -> bool {
        !self.relays.is_empty()
    }

    pub fn ipv4_set(&self) -> BTreeSet<Ipv4Addr> {
        self.relays.iter().map(|r| r.ipv4).collect()
    }

    pub fn representative_relay(&self) -> Option<(Ipv4Addr, u16)> {
        let first = self.relays.first()?;
        let port = first.port_range.map(|r| r[0]).unwrap_or(27015);
        Some((first.ipv4, port))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdrCatalog {
    pub appid: u32,
    pub revision: u64,
    pub pops: BTreeMap<String, PopInfo>,
    pub fetched_at_unix: i64,
    pub from_cache: bool,
    pub is_stale: bool,
}

impl SdrCatalog {
    pub fn blockable_pops(&self) -> impl Iterator<Item = &PopInfo> {
        self.pops.values().filter(|p| p.is_blockable())
    }

    pub fn pops_by_region(&self) -> BTreeMap<Region, Vec<&PopInfo>> {
        let mut grouped: BTreeMap<Region, Vec<&PopInfo>> = BTreeMap::new();
        for pop in self.pops.values() {
            grouped.entry(pop.region).or_default().push(pop);
        }
        grouped
    }

    pub fn build_blocks_for_blocked_codes(&self, blocked_codes: &BTreeSet<String>) -> Vec<PopBlock> {
        let mut blocks = Vec::new();
        for code in blocked_codes {
            if let Some(pop) = self.pops.get(code) {
                if pop.is_blockable() {
                    let mut ips: Vec<Ipv4Addr> = pop.ipv4_set().into_iter().collect();
                    ips.sort();
                    blocks.push(PopBlock {
                        pop_code: pop.code.clone(),
                        ips,
                    });
                }
            }
        }
        blocks.sort_by(|a, b| a.pop_code.cmp(&b.pop_code));
        blocks
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PopStatus {
    Allowed,
    Blocked,
    Drifted {
        missing_ips: Vec<Ipv4Addr>,
        stale_ips: Vec<Ipv4Addr>,
        incomplete_direction: bool,
    },
    Unblockable,
}

impl PopStatus {
    pub fn is_blocked_like(&self) -> bool {
        matches!(self, PopStatus::Blocked | PopStatus::Drifted { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            PopStatus::Allowed => "Allowed",
            PopStatus::Blocked => "Blocked",
            PopStatus::Drifted { .. } => "Drifted / Out of Sync",
            PopStatus::Unblockable => "Unblockable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftReport {
    pub statuses: BTreeMap<String, PopStatus>,
    pub drifted_pops: Vec<String>,
    pub orphaned_pops: Vec<String>,
    pub allowed_blockable_count: usize,
    pub blocked_count: usize,
    pub unblockable_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPreset {
    pub name: String,
    pub allowed_pops: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub selected_appid: u32,
    #[serde(default)]
    pub custom_presets: Vec<UserPreset>,
    #[serde(default)]
    pub cached_pings_ms: BTreeMap<String, u32>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            selected_appid: APPID_DEADLOCK,
            custom_presets: Vec::new(),
            cached_pings_ms: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMethod {
    Icmp,
    Tcp,
    Udp,
}

impl ProbeMethod {
    pub fn label(self) -> &'static str {
        match self {
            ProbeMethod::Icmp => "ICMP",
            ProbeMethod::Tcp => "TCP",
            ProbeMethod::Udp => "UDP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySample {
    pub rtt_ms: u32,
    pub method: ProbeMethod,
    pub is_cached: bool,
}
