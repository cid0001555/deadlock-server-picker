use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::firewall::{FirewallState, PopBlock};
use crate::models::{DriftReport, PopStatus, SdrCatalog};

pub const MIN_RECOMMENDED_ALLOWED_POPS: usize = 2;

pub fn compute_drift(catalog: &SdrCatalog, fw_state: &FirewallState) -> DriftReport {
    let mut statuses = BTreeMap::new();
    let mut drifted_pops = Vec::new();
    let mut allowed_blockable_count = 0usize;
    let mut blocked_count = 0usize;
    let mut unblockable_count = 0usize;

    for (code, pop) in &catalog.pops {
        if !pop.is_blockable() {
            unblockable_count += 1;
            statuses.insert(code.clone(), PopStatus::Unblockable);
            continue;
        }

        if let Some(active_ips) = fw_state.blocked_by_pop.get(code) {
            let expected = pop.ipv4_set();
            let incomplete = fw_state.incomplete_pops.contains(code);

            if *active_ips == expected && !incomplete {
                blocked_count += 1;
                statuses.insert(code.clone(), PopStatus::Blocked);
            } else {
                let missing_ips: Vec<Ipv4Addr> = expected.difference(active_ips).copied().collect();
                let stale_ips: Vec<Ipv4Addr> = active_ips.difference(&expected).copied().collect();
                blocked_count += 1;
                drifted_pops.push(code.clone());
                statuses.insert(
                    code.clone(),
                    PopStatus::Drifted {
                        missing_ips,
                        stale_ips,
                        incomplete_direction: incomplete,
                    },
                );
            }
        } else {
            allowed_blockable_count += 1;
            statuses.insert(code.clone(), PopStatus::Allowed);
        }
    }

    let orphaned_pops: Vec<String> = fw_state
        .blocked_by_pop
        .keys()
        .filter(|code| !catalog.pops.contains_key(*code))
        .cloned()
        .collect();

    DriftReport {
        statuses,
        drifted_pops,
        orphaned_pops,
        allowed_blockable_count,
        blocked_count,
        unblockable_count,
    }
}

/// Preserves every currently blocked PoP that still exists and is blockable in `catalog`,
/// updating its IP list to the latest SDR revision and dropping orphaned/retired rules.
pub fn build_resync_blocks(catalog: &SdrCatalog, fw_state: &FirewallState) -> Vec<PopBlock> {
    let mut blocks = Vec::new();
    for code in fw_state.blocked_by_pop.keys() {
        if let Some(pop) = catalog.pops.get(code) {
            if pop.is_blockable() {
                let mut ips: Vec<Ipv4Addr> = pop.ipv4_set().into_iter().collect();
                ips.sort();
                blocks.push(PopBlock {
                    pop_code: code.clone(),
                    ips,
                });
            }
        }
    }
    blocks.sort_by(|a, b| a.pop_code.cmp(&b.pop_code));
    blocks
}

pub fn low_allowed_warning(allowed_blockable_count: usize) -> Option<String> {
    if allowed_blockable_count < MIN_RECOMMENDED_ALLOWED_POPS {
        Some(format!(
            "Only {allowed_blockable_count} blockable PoP(s) remain allowed (recommended minimum: {MIN_RECOMMENDED_ALLOWED_POPS}). Allowing too few PoPs can cause queue stalls or match-accept timeouts."
        ))
    } else {
        None
    }
}
