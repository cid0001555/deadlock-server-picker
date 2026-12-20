use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

use chrono::Utc;
use serde::Deserialize;
use tracing::{debug, warn};

use crate::error::{DspError, Result};
use crate::models::{PopInfo, RelayInfo, RouteHint, SdrCatalog};
use crate::regions::classify_pop;
use crate::storage;

const SDR_ENDPOINT_BASE: &str = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const STALE_CACHE_THRESHOLD_SECS: i64 = 24 * 60 * 60;
const MAX_ROUTE_HINTS: usize = 3;

#[derive(Debug, Deserialize)]
struct RawSdrConfig {
    revision: u64,
    #[serde(default)]
    pops: BTreeMap<String, RawPop>,
    #[serde(default)]
    typical_pings: Vec<serde_json::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    success: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RawPop {
    #[serde(default)]
    desc: Option<String>,
    #[serde(default)]
    geo: Option<[f64; 2]>,
    #[serde(default)]
    relays: Option<Vec<RawRelay>>,
}

#[derive(Debug, Deserialize)]
struct RawRelay {
    ipv4: String,
    #[serde(default)]
    port_range: Option<[u16; 2]>,
}

fn parse_typical_ping(val: &serde_json::Value) -> Option<(String, String, u32)> {
    let arr = val.as_array()?;
    if arr.len() < 3 {
        return None;
    }
    let a = arr[0].as_str()?.trim().to_ascii_lowercase();
    let b = arr[1].as_str()?.trim().to_ascii_lowercase();
    let ms = arr[2].as_u64()?;
    let ms_u32 = u32::try_from(ms).ok()?;
    Some((a, b, ms_u32))
}

pub fn parse_sdr_json(
    appid: u32,
    raw_json: &str,
    fetched_at_unix: i64,
    from_cache: bool,
    is_stale: bool,
) -> Result<SdrCatalog> {
    let raw: RawSdrConfig = serde_json::from_str(raw_json)?;

    let mut pops: BTreeMap<String, PopInfo> = BTreeMap::new();
    for (raw_code, raw_pop) in raw.pops {
        let code = raw_code.trim().to_ascii_lowercase();
        if code.is_empty() {
            continue;
        }
        let desc = raw_pop
            .desc
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| code.to_uppercase());
        let region = classify_pop(&code, raw_pop.geo);
        let relays = raw_pop
            .relays
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| match r.ipv4.trim().parse::<Ipv4Addr>() {
                Ok(ipv4) => Some(RelayInfo {
                    ipv4,
                    port_range: r.port_range,
                }),
                Err(err) => {
                    debug!(pop = %code, ip = %r.ipv4, ?err, "skipping unparseable relay ipv4");
                    None
                }
            })
            .collect();

        pops.insert(
            code.clone(),
            PopInfo {
                code,
                desc,
                region,
                geo: raw_pop.geo,
                relays,
                route_hints: Vec::new(),
            },
        );
    }

    // Track which PoPs actually have relays so relay-less PoPs only reference blockable relay hubs.
    let blockable_codes: std::collections::BTreeSet<String> = pops
        .iter()
        .filter(|(_, p)| p.is_blockable())
        .map(|(k, _)| k.clone())
        .collect();

    let mut hint_maps: HashMap<String, HashMap<String, u32>> = HashMap::new();
    for entry in &raw.typical_pings {
        let Some((a, b, ms)) = parse_typical_ping(entry) else {
            continue;
        };
        if let Some(pop_a) = pops.get(&a) {
            if !pop_a.is_blockable() && blockable_codes.contains(&b) {
                let m = hint_maps.entry(a.clone()).or_default();
                m.entry(b.clone())
                    .and_modify(|prev| {
                        if ms < *prev {
                            *prev = ms;
                        }
                    })
                    .or_insert(ms);
            }
        }
        if let Some(pop_b) = pops.get(&b) {
            if !pop_b.is_blockable() && blockable_codes.contains(&a) {
                let m = hint_maps.entry(b.clone()).or_default();
                m.entry(a.clone())
                    .and_modify(|prev| {
                        if ms < *prev {
                            *prev = ms;
                        }
                    })
                    .or_insert(ms);
            }
        }
    }

    for (code, peers) in hint_maps {
        if let Some(pop) = pops.get_mut(&code) {
            let mut hints: Vec<RouteHint> = peers
                .into_iter()
                .map(|(relay_pop, typical_ms)| RouteHint {
                    relay_pop,
                    typical_ms,
                })
                .collect();
            hints.sort_by(|x, y| {
                x.typical_ms
                    .cmp(&y.typical_ms)
                    .then_with(|| x.relay_pop.cmp(&y.relay_pop))
            });
            hints.truncate(MAX_ROUTE_HINTS);
            pop.route_hints = hints;
        }
    }

    Ok(SdrCatalog {
        appid,
        revision: raw.revision,
        pops,
        fetched_at_unix,
        from_cache,
        is_stale,
    })
}

pub fn sdr_url(appid: u32) -> String {
    format!("{SDR_ENDPOINT_BASE}?appid={appid}")
}

pub async fn fetch_sdr_catalog(appid: u32, offline: bool) -> Result<SdrCatalog> {
    let now = Utc::now().timestamp();

    if offline {
        let path_display = storage::sdr_cache_path(appid)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| format!("sdr_{appid}.json"));
        let env = storage::load_sdr_cache(appid)?.ok_or(DspError::OfflineCacheMissing {
            appid,
            path: path_display,
        })?;
        return parse_sdr_json(appid, &env.raw_json, env.fetched_at_unix, true, true);
    }

    let url = sdr_url(appid);
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .user_agent("deadlock-server-picker/0.1")
        .build()?;

    match fetch_raw_text(&client, &url).await {
        Ok(raw_json) => {
            let catalog = parse_sdr_json(appid, &raw_json, now, false, false)?;
            if let Err(err) = storage::save_sdr_cache(appid, now, &raw_json) {
                warn!(appid, ?err, "failed to save SDR cache");
            }
            Ok(catalog)
        }
        Err(net_err) => {
            warn!(appid, ?net_err, "failed to fetch live SDR config; trying cache fallback");
            if let Ok(Some(env)) = storage::load_sdr_cache(appid) {
                let is_old = now.saturating_sub(env.fetched_at_unix) > STALE_CACHE_THRESHOLD_SECS;
                let _ = is_old;
                // Mark as stale whenever we fell back to cache instead of live data.
                return parse_sdr_json(appid, &env.raw_json, env.fetched_at_unix, true, true);
            }
            Err(net_err)
        }
    }
}

async fn fetch_raw_text(client: &reqwest::Client, url: &str) -> Result<String> {
    let resp = client.get(url).send().await?.error_for_status()?;
    Ok(resp.text().await?)
}
