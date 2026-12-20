use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use dsp_core::drift::{build_resync_blocks, compute_drift, low_allowed_warning};
use dsp_core::firewall::{default_backend, FirewallState, PopBlock};
use dsp_core::models::{
    DriftReport, GamePreset, LatencySample, PopStatus, Region, SdrCatalog,
};
use dsp_core::prober::probe_pops_bounded;
use dsp_core::sdr::fetch_sdr_catalog;
use dsp_core::storage;
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "dsp",
    version,
    about = "Deadlock Server Picker CLI — isolated OS firewall rules for Valve SDR PoPs"
)]
struct Cli {
    /// Game app preset or Steam AppID (`deadlock`, `cs2`, or numeric appid)
    #[arg(long, global = true, default_value = "deadlock")]
    app: String,

    /// Use cached SDR config only (do not contact Steam API)
    #[arg(long, global = true)]
    offline: bool,

    /// Preview planned firewall actions without modifying the OS firewall
    #[arg(long, global = true)]
    dry_run: bool,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show SDR PoP status, drift state, and optional live latency
    Status {
        /// Probe latency for all blockable PoPs
        #[arg(long)]
        ping: bool,
    },

    /// Apply firewall rules to allow/block specified PoPs
    Apply {
        /// Allow all blockable PoPs in the given region(s) (na, sa, eu, as, oc, me, af)
        #[arg(long, value_delimiter = ',')]
        region: Vec<String>,

        /// Explicitly allow PoP code(s)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,

        /// Explicitly block PoP code(s)
        #[arg(long, value_delimiter = ',')]
        block: Vec<String>,

        /// Allow only blockable PoPs with measured ping <= N ms
        #[arg(long)]
        max_ping: Option<u32>,
    },

    /// Update drifted PoPs in the OS firewall to match the current SDR revision
    Resync,

    /// Remove all firewall rules created by Deadlock Server Picker
    Reset,
}

#[derive(Serialize)]
struct StatusPopJson {
    code: String,
    desc: String,
    region: String,
    blockable: bool,
    relay_count: usize,
    ping_ms: Option<u32>,
    ping_method: Option<String>,
    ping_cached: bool,
    status: PopStatus,
    route_hints: Vec<String>,
}

#[derive(Serialize)]
struct StatusJsonOutput {
    appid: u32,
    revision: u64,
    from_cache: bool,
    is_stale: bool,
    backend: String,
    is_elevated: bool,
    read_limited: bool,
    allowed_blockable_count: usize,
    blocked_count: usize,
    unblockable_count: usize,
    drifted_pops: Vec<String>,
    orphaned_pops: Vec<String>,
    warnings: Vec<String>,
    pops: Vec<StatusPopJson>,
}

#[derive(Serialize)]
struct ActionJsonOutput {
    action: String,
    dry_run: bool,
    appid: u32,
    revision: u64,
    from_cache: bool,
    is_stale: bool,
    backend: String,
    allowed_pops: Vec<String>,
    blocked_pops: Vec<String>,
    unblockable_pops: Vec<String>,
    warnings: Vec<String>,
    commands: Vec<String>,
    verified_blocked_count: Option<usize>,
    verified_drifted_pops: Option<Vec<String>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::WARN.into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let preset = GamePreset::parse_cli(&cli.app).with_context(|| {
        format!(
            "Invalid --app value '{}'. Use 'deadlock', 'cs2', or a numeric Steam AppID.",
            cli.app
        )
    })?;
    let appid = preset.appid();

    let backend = default_backend();

    match cli.command {
        Commands::Status { ping } => {
            let catalog = fetch_sdr_catalog(appid, cli.offline).await?;
            let fw_state = backend.read_state()?;
            let report = compute_drift(&catalog, &fw_state);
            let mut cfg = storage::load_config().unwrap_or_default();

            let mut pings: BTreeMap<String, LatencySample> = BTreeMap::new();
            for (k, &v) in &cfg.cached_pings_ms {
                pings.insert(
                    k.clone(),
                    LatencySample {
                        rtt_ms: v,
                        method: dsp_core::models::ProbeMethod::Icmp,
                        is_cached: true,
                    },
                );
            }

            if ping {
                let targets = catalog
                    .blockable_pops()
                    .filter_map(|p| {
                        let (ip, port) = p.representative_relay()?;
                        Some((p.code.clone(), ip, port))
                    })
                    .collect();
                let measured = probe_pops_bounded(targets, None).await;
                let mut changed = false;
                for (code, sample_opt) in measured {
                    if let Some(sample) = sample_opt {
                        cfg.cached_pings_ms.insert(code.clone(), sample.rtt_ms);
                        pings.insert(code, sample);
                        changed = true;
                    }
                }
                if changed {
                    let _ = storage::save_config(&cfg);
                }
            }

            if cli.json {
                print_status_json(&catalog, &fw_state, &report, &pings)?;
            } else {
                print_status_text(&catalog, &fw_state, &report, &pings);
            }
        }
        Commands::Apply {
            region,
            allow,
            block,
            max_ping,
        } => {
            if region.is_empty() && allow.is_empty() && block.is_empty() && max_ping.is_none() {
                bail!("Specify at least one of --region, --allow, --block, or --max-ping.");
            }

            let catalog = fetch_sdr_catalog(appid, cli.offline).await?;
            let parsed_regions = parse_regions(&region)?;
            let allow_codes = normalize_and_validate_pops(&catalog, &allow)?;
            let block_codes = normalize_and_validate_pops(&catalog, &block)?;

            let mut warnings = Vec::new();
            if catalog.is_stale {
                warnings.push("Using stale cached SDR config.".to_string());
            }

            for code in allow_codes.iter().chain(block_codes.iter()) {
                if !catalog.pops[code].is_blockable() {
                    warnings.push(format!(
                        "PoP '{code}' has no relay IPs (unblockable / relay-less) and cannot be blocked directly."
                    ));
                }
            }

            // Probe pings if --max-ping is requested.
            let measured_pings = if max_ping.is_some() {
                if !cli.json {
                    eprintln!("Probing blockable PoPs for --max-ping filter...");
                }
                let targets = catalog
                    .blockable_pops()
                    .filter_map(|p| {
                        let (ip, port) = p.representative_relay()?;
                        Some((p.code.clone(), ip, port))
                    })
                    .collect();
                let res = probe_pops_bounded(targets, None).await;
                let mut map = BTreeMap::new();
                for (code, sample_opt) in res {
                    if let Some(sample) = sample_opt {
                        map.insert(code, sample.rtt_ms);
                    }
                }
                map
            } else {
                BTreeMap::new()
            };

            let has_allow_selector =
                !parsed_regions.is_empty() || !allow_codes.is_empty() || max_ping.is_some();

            let mut desired_blocked: BTreeSet<String> = BTreeSet::new();
            let mut desired_allowed: BTreeSet<String> = BTreeSet::new();

            if has_allow_selector {
                let mut allowed_set: BTreeSet<String> = BTreeSet::new();

                // Base set from --region and --allow
                if !parsed_regions.is_empty() || !allow_codes.is_empty() {
                    for pop in catalog.blockable_pops() {
                        if parsed_regions.contains(&pop.region) || allow_codes.contains(&pop.code) {
                            allowed_set.insert(pop.code.clone());
                        }
                    }
                } else {
                    // Only --max-ping supplied: start from all blockable PoPs
                    for pop in catalog.blockable_pops() {
                        allowed_set.insert(pop.code.clone());
                    }
                }

                // Filter by --max-ping if present
                if let Some(limit_ms) = max_ping {
                    allowed_set.retain(|code| {
                        measured_pings
                            .get(code)
                            .map(|&ms| ms <= limit_ms)
                            .unwrap_or(false)
                    });
                }

                // Subtract explicit --block entries
                for code in &block_codes {
                    allowed_set.remove(code);
                }

                for pop in catalog.blockable_pops() {
                    if allowed_set.contains(&pop.code) {
                        desired_allowed.insert(pop.code.clone());
                    } else {
                        desired_blocked.insert(pop.code.clone());
                    }
                }
            } else {
                // Only --block was provided: block those and allow the rest.
                for pop in catalog.blockable_pops() {
                    if block_codes.contains(&pop.code) {
                        desired_blocked.insert(pop.code.clone());
                    } else {
                        desired_allowed.insert(pop.code.clone());
                    }
                }
            }

            let unblockable_pops: Vec<String> = catalog
                .pops
                .values()
                .filter(|p| !p.is_blockable())
                .map(|p| p.code.clone())
                .collect();

            if let Some(w) = low_allowed_warning(desired_allowed.len()) {
                warnings.push(w);
            }

            let blocks: Vec<PopBlock> = catalog.build_blocks_for_blocked_codes(&desired_blocked);
            let commands = backend.dry_run_commands(&blocks);

            if cli.dry_run {
                let out = ActionJsonOutput {
                    action: "apply".to_string(),
                    dry_run: true,
                    appid: catalog.appid,
                    revision: catalog.revision,
                    from_cache: catalog.from_cache,
                    is_stale: catalog.is_stale,
                    backend: backend.name().to_string(),
                    allowed_pops: desired_allowed.into_iter().collect(),
                    blocked_pops: desired_blocked.into_iter().collect(),
                    unblockable_pops,
                    warnings,
                    commands,
                    verified_blocked_count: None,
                    verified_drifted_pops: None,
                };
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    print_action_text(&out);
                }
                return Ok(());
            }

            let verified = backend.apply_blocks(&blocks)?;
            let drift = compute_drift(&catalog, &verified);
            let out = ActionJsonOutput {
                action: "apply".to_string(),
                dry_run: false,
                appid: catalog.appid,
                revision: catalog.revision,
                from_cache: catalog.from_cache,
                is_stale: catalog.is_stale,
                backend: verified.backend,
                allowed_pops: desired_allowed.into_iter().collect(),
                blocked_pops: desired_blocked.into_iter().collect(),
                unblockable_pops,
                warnings,
                commands,
                verified_blocked_count: Some(drift.blocked_count),
                verified_drifted_pops: Some(drift.drifted_pops),
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print_action_text(&out);
                print_in_game_tip();
            }
        }
        Commands::Resync => {
            let catalog = fetch_sdr_catalog(appid, cli.offline).await?;
            let fw_state = backend.read_state()?;
            let report = compute_drift(&catalog, &fw_state);
            let blocks = build_resync_blocks(&catalog, &fw_state);
            let commands = backend.dry_run_commands(&blocks);

            let blocked_pops: Vec<String> = blocks.iter().map(|b| b.pop_code.clone()).collect();
            let blocked_set: BTreeSet<String> = blocked_pops.iter().cloned().collect();
            let allowed_pops: Vec<String> = catalog
                .blockable_pops()
                .filter(|p| !blocked_set.contains(&p.code))
                .map(|p| p.code.clone())
                .collect();
            let unblockable_pops: Vec<String> = catalog
                .pops
                .values()
                .filter(|p| !p.is_blockable())
                .map(|p| p.code.clone())
                .collect();

            let mut warnings = Vec::new();
            if catalog.is_stale {
                warnings.push("Using stale cached SDR config.".to_string());
            }
            if report.drifted_pops.is_empty() && report.orphaned_pops.is_empty() {
                warnings.push("All active firewall rules are already in sync with this SDR revision.".to_string());
            }

            if cli.dry_run {
                let out = ActionJsonOutput {
                    action: "resync".to_string(),
                    dry_run: true,
                    appid: catalog.appid,
                    revision: catalog.revision,
                    from_cache: catalog.from_cache,
                    is_stale: catalog.is_stale,
                    backend: backend.name().to_string(),
                    allowed_pops,
                    blocked_pops,
                    unblockable_pops,
                    warnings,
                    commands,
                    verified_blocked_count: None,
                    verified_drifted_pops: None,
                };
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    print_action_text(&out);
                }
                return Ok(());
            }

            let verified = backend.apply_blocks(&blocks)?;
            let after = compute_drift(&catalog, &verified);
            let out = ActionJsonOutput {
                action: "resync".to_string(),
                dry_run: false,
                appid: catalog.appid,
                revision: catalog.revision,
                from_cache: catalog.from_cache,
                is_stale: catalog.is_stale,
                backend: verified.backend,
                allowed_pops,
                blocked_pops,
                unblockable_pops,
                warnings,
                commands,
                verified_blocked_count: Some(after.blocked_count),
                verified_drifted_pops: Some(after.drifted_pops),
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print_action_text(&out);
                print_in_game_tip();
            }
        }
        Commands::Reset => {
            let catalog = fetch_sdr_catalog(appid, cli.offline).await.ok();
            let commands = backend.dry_run_reset_commands();

            let (rev, from_cache, is_stale, allowed_pops, unblockable_pops) = match &catalog {
                Some(cat) => (
                    cat.revision,
                    cat.from_cache,
                    cat.is_stale,
                    cat.blockable_pops().map(|p| p.code.clone()).collect(),
                    cat.pops
                        .values()
                        .filter(|p| !p.is_blockable())
                        .map(|p| p.code.clone())
                        .collect(),
                ),
                None => (0, false, false, Vec::new(), Vec::new()),
            };

            if cli.dry_run {
                let out = ActionJsonOutput {
                    action: "reset".to_string(),
                    dry_run: true,
                    appid,
                    revision: rev,
                    from_cache,
                    is_stale,
                    backend: backend.name().to_string(),
                    allowed_pops,
                    blocked_pops: Vec::new(),
                    unblockable_pops,
                    warnings: Vec::new(),
                    commands,
                    verified_blocked_count: None,
                    verified_drifted_pops: None,
                };
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    print_action_text(&out);
                }
                return Ok(());
            }

            let verified = backend.reset_all()?;
            let out = ActionJsonOutput {
                action: "reset".to_string(),
                dry_run: false,
                appid,
                revision: rev,
                from_cache,
                is_stale,
                backend: verified.backend,
                allowed_pops,
                blocked_pops: Vec::new(),
                unblockable_pops,
                warnings: Vec::new(),
                commands,
                verified_blocked_count: Some(verified.blocked_by_pop.len()),
                verified_drifted_pops: Some(Vec::new()),
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print_action_text(&out);
            }
        }
    }

    Ok(())
}

fn parse_regions(inputs: &[String]) -> Result<BTreeSet<Region>> {
    let mut regions = BTreeSet::new();
    for raw in inputs {
        let Some(r) = Region::parse_cli(raw) else {
            bail!(
                "Unknown region '{raw}'. Valid values: na, sa, eu, as (asia), oc (oceania), me (middle-east), af (africa)."
            );
        };
        regions.insert(r);
    }
    Ok(regions)
}

fn normalize_and_validate_pops(catalog: &SdrCatalog, inputs: &[String]) -> Result<BTreeSet<String>> {
    let mut valid = BTreeSet::new();
    let mut unknown = Vec::new();
    for raw in inputs {
        let code = raw.trim().to_ascii_lowercase();
        if code.is_empty() {
            continue;
        }
        if catalog.pops.contains_key(&code) {
            valid.insert(code);
        } else {
            unknown.push(code);
        }
    }
    if !unknown.is_empty() {
        bail!("Unknown PoP code(s): {}", unknown.join(", "));
    }
    Ok(valid)
}

fn print_status_json(
    catalog: &SdrCatalog,
    fw_state: &FirewallState,
    report: &DriftReport,
    pings: &BTreeMap<String, LatencySample>,
) -> Result<()> {
    let mut warnings = Vec::new();
    if catalog.is_stale {
        warnings.push("Using stale cached SDR config.".to_string());
    }
    if fw_state.read_limited {
        warnings.push("OS firewall state could not be read without elevated privileges.".to_string());
    }
    if !report.drifted_pops.is_empty() {
        warnings.push(format!(
            "Drifted PoPs detected ({}): run `dsp resync`.",
            report.drifted_pops.join(", ")
        ));
    }
    if let Some(w) = low_allowed_warning(report.allowed_blockable_count) {
        warnings.push(w);
    }

    let pops = catalog
        .pops
        .values()
        .map(|p| {
            let sample = pings.get(&p.code);
            StatusPopJson {
                code: p.code.clone(),
                desc: p.desc.clone(),
                region: p.region.display_name().to_string(),
                blockable: p.is_blockable(),
                relay_count: p.relays.len(),
                ping_ms: sample.map(|s| s.rtt_ms),
                ping_method: sample.map(|s| s.method.label().to_string()),
                ping_cached: sample.map(|s| s.is_cached).unwrap_or(false),
                status: report.statuses[&p.code].clone(),
                route_hints: p
                    .route_hints
                    .iter()
                    .map(|h| format!("{} (~{}ms)", h.relay_pop, h.typical_ms))
                    .collect(),
            }
        })
        .collect();

    let out = StatusJsonOutput {
        appid: catalog.appid,
        revision: catalog.revision,
        from_cache: catalog.from_cache,
        is_stale: catalog.is_stale,
        backend: fw_state.backend.clone(),
        is_elevated: fw_state.is_elevated,
        read_limited: fw_state.read_limited,
        allowed_blockable_count: report.allowed_blockable_count,
        blocked_count: report.blocked_count,
        unblockable_count: report.unblockable_count,
        drifted_pops: report.drifted_pops.clone(),
        orphaned_pops: report.orphaned_pops.clone(),
        warnings,
        pops,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn print_status_text(
    catalog: &SdrCatalog,
    fw_state: &FirewallState,
    report: &DriftReport,
    pings: &BTreeMap<String, LatencySample>,
) {
    let cache_tag = if catalog.is_stale {
        " [STALE CACHE]"
    } else if catalog.from_cache {
        " [CACHED]"
    } else {
        " [LIVE]"
    };
    println!(
        "Deadlock Server Picker | AppID {} | SDR Rev {}{}",
        catalog.appid, catalog.revision, cache_tag
    );
    println!(
        "Backend: {} | Elevated: {} | Allowed: {} | Blocked: {} | Unblockable: {}",
        fw_state.backend,
        if fw_state.is_elevated { "yes" } else { "no" },
        report.allowed_blockable_count,
        report.blocked_count,
        report.unblockable_count
    );

    if fw_state.read_limited {
        println!("WARNING: Unprivileged firewall read limited; active rules could not be inspected.");
    }
    if !report.drifted_pops.is_empty() {
        println!(
            "WARNING: Drifted PoPs out of sync with SDR revision: {} (run `dsp resync`)",
            report.drifted_pops.join(", ")
        );
    }
    if !report.orphaned_pops.is_empty() {
        println!(
            "INFO: Orphaned firewall rules for retired PoPs: {} (run `dsp resync` to clean)",
            report.orphaned_pops.join(", ")
        );
    }
    if let Some(w) = low_allowed_warning(report.allowed_blockable_count) {
        println!("WARNING: {w}");
    }

    let grouped = catalog.pops_by_region();
    for region in Region::ALL {
        let Some(pops) = grouped.get(&region) else {
            continue;
        };
        println!("\n=== {} ===", region.display_name());
        for pop in pops {
            let status = &report.statuses[&pop.code];
            let ping_col = match pings.get(&pop.code) {
                Some(s) if s.is_cached => format!("{}ms*", s.rtt_ms),
                Some(s) => format!("{}ms", s.rtt_ms),
                None => "-".to_string(),
            };
            let detail = if pop.is_blockable() {
                format!("{} relays", pop.relays.len())
            } else if pop.route_hints.is_empty() {
                "relay-less".to_string()
            } else {
                let hints: Vec<String> = pop
                    .route_hints
                    .iter()
                    .map(|h| format!("{}:{}ms", h.relay_pop, h.typical_ms))
                    .collect();
                format!("relay-less -> {}", hints.join(", "))
            };
            println!(
                "  {:<6} {:<36} {:>7}  {:<21} {}",
                pop.code,
                pop.desc,
                ping_col,
                status.label(),
                detail
            );
        }
    }
}

fn print_action_text(out: &ActionJsonOutput) {
    let mode = if out.dry_run { "DRY RUN" } else { "APPLIED" };
    let cache_tag = if out.is_stale { " [STALE CACHE]" } else { "" };
    println!(
        "[{mode}] {} | AppID {} | SDR Rev {}{} | Backend: {}",
        out.action.to_uppercase(),
        out.appid,
        out.revision,
        cache_tag,
        out.backend
    );

    for w in &out.warnings {
        println!("WARNING: {w}");
    }

    if !out.allowed_pops.is_empty() {
        println!(
            "Allowed ({}): {}",
            out.allowed_pops.len(),
            out.allowed_pops.join(", ")
        );
    }
    if !out.blocked_pops.is_empty() {
        println!(
            "Blocked ({}): {}",
            out.blocked_pops.len(),
            out.blocked_pops.join(", ")
        );
    }
    if !out.unblockable_pops.is_empty() {
        println!(
            "Unblockable / Relay-less ({}): {}",
            out.unblockable_pops.len(),
            out.unblockable_pops.join(", ")
        );
    }

    if let Some(count) = out.verified_blocked_count {
        let drifted = out
            .verified_drifted_pops
            .as_ref()
            .map(|d| d.len())
            .unwrap_or(0);
        println!("Verified OS firewall state: {count} blocked PoP(s), {drifted} drifted.");
    }

    println!("\nFirewall actions:");
    for line in &out.commands {
        println!("  {line}");
    }
}

fn print_in_game_tip() {
    println!(
        "\nTip: Restart Steam/Deadlock after applying rules, then verify in-game via F7 -> `net_print_sdr_ping_times` and `net_connection_status`."
    );
}
