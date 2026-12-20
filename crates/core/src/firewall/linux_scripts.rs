use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::error::Result;
use crate::firewall::{validate_pop_code, PopBlock};

pub const NFT_TABLE_NAME: &str = "deadlock_server_picker";
pub const IPTABLES_CHAIN_NAME: &str = "DEADLOCK_SERVER_PICKER";
pub const STATE_MARKER: &str = "__DSP_STATE_BEGIN__";

fn sanitize_nft_set_name(pop_code: &str) -> String {
    let suffix: String = pop_code
        .chars()
        .map(|c| if c == '-' { '_' } else { c })
        .collect();
    format!("pop_{suffix}")
}

fn normalized_blocks(blocks: &[PopBlock]) -> Result<Vec<(String, Vec<Ipv4Addr>)>> {
    let mut out = Vec::with_capacity(blocks.len());
    for block in blocks {
        validate_pop_code(&block.pop_code)?;
        if block.ips.is_empty() {
            continue;
        }
        let mut ips: Vec<Ipv4Addr> = block.ips.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        ips.sort();
        out.push((block.pop_code.clone(), ips));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Generates an isolated, atomic `nftables` script scoped exclusively to `table inet deadlock_server_picker`.
/// Never emits `flush ruleset`.
pub fn generate_nft_apply_script(blocks: &[PopBlock]) -> Result<String> {
    let norm = normalized_blocks(blocks)?;
    if norm.is_empty() {
        return Ok(generate_nft_reset_script());
    }

    let mut script = String::new();
    script.push_str(&format!("add table inet {NFT_TABLE_NAME}\n"));
    script.push_str(&format!("flush table inet {NFT_TABLE_NAME}\n"));
    script.push_str(&format!("table inet {NFT_TABLE_NAME} {{\n"));

    for (code, ips) in &norm {
        let set_name = sanitize_nft_set_name(code);
        let ip_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
        script.push_str(&format!("    set {set_name} {{\n"));
        script.push_str("        type ipv4_addr\n");
        script.push_str(&format!("        elements = {{ {} }}\n", ip_list.join(", ")));
        script.push_str("    }\n");
    }

    script.push_str("    chain input {\n");
    script.push_str("        type filter hook input priority 0; policy accept;\n");
    for (code, _) in &norm {
        let set_name = sanitize_nft_set_name(code);
        script.push_str(&format!("        ip saddr @{set_name} drop\n"));
    }
    script.push_str("    }\n");

    script.push_str("    chain output {\n");
    script.push_str("        type filter hook output priority 0; policy accept;\n");
    for (code, _) in &norm {
        let set_name = sanitize_nft_set_name(code);
        script.push_str(&format!("        ip daddr @{set_name} drop\n"));
    }
    script.push_str("    }\n");
    script.push_str("}\n");

    Ok(script)
}

/// Generates an atomic `nftables` reset script that removes ONLY `table inet deadlock_server_picker`.
pub fn generate_nft_reset_script() -> String {
    format!("add table inet {NFT_TABLE_NAME}\ndelete table inet {NFT_TABLE_NAME}\n")
}

/// Generates an isolated `iptables` batch script using ONLY the custom chain `DEADLOCK_SERVER_PICKER`.
/// Never emits a bare `iptables -F`.
pub fn generate_iptables_apply_script(blocks: &[PopBlock]) -> Result<String> {
    let norm = normalized_blocks(blocks)?;
    if norm.is_empty() {
        return Ok(generate_iptables_reset_script());
    }

    let mut script = String::new();
    script.push_str("set -eu\n");
    script.push_str(&format!("iptables -N {IPTABLES_CHAIN_NAME} 2>/dev/null || true\n"));
    script.push_str(&format!("iptables -F {IPTABLES_CHAIN_NAME}\n"));
    script.push_str(&format!(
        "iptables -C INPUT -j {IPTABLES_CHAIN_NAME} 2>/dev/null || iptables -I INPUT 1 -j {IPTABLES_CHAIN_NAME}\n"
    ));
    script.push_str(&format!(
        "iptables -C OUTPUT -j {IPTABLES_CHAIN_NAME} 2>/dev/null || iptables -I OUTPUT 1 -j {IPTABLES_CHAIN_NAME}\n"
    ));

    for (code, ips) in &norm {
        for ip in ips {
            script.push_str(&format!(
                "iptables -A {IPTABLES_CHAIN_NAME} -s {ip}/32 -m comment --comment \"dsp:{code}\" -j DROP\n"
            ));
            script.push_str(&format!(
                "iptables -A {IPTABLES_CHAIN_NAME} -d {ip}/32 -m comment --comment \"dsp:{code}\" -j DROP\n"
            ));
        }
    }

    Ok(script)
}

/// Generates an isolated `iptables` reset script removing jumps and deleting `DEADLOCK_SERVER_PICKER`.
pub fn generate_iptables_reset_script() -> String {
    format!(
        "set -eu\n\
         while iptables -C INPUT -j {IPTABLES_CHAIN_NAME} 2>/dev/null; do iptables -D INPUT -j {IPTABLES_CHAIN_NAME}; done\n\
         while iptables -C OUTPUT -j {IPTABLES_CHAIN_NAME} 2>/dev/null; do iptables -D OUTPUT -j {IPTABLES_CHAIN_NAME}; done\n\
         iptables -F {IPTABLES_CHAIN_NAME} 2>/dev/null || true\n\
         iptables -X {IPTABLES_CHAIN_NAME} 2>/dev/null || true\n"
    )
}

/// Wraps an `nftables` script + post-apply state verification read into a single shell script
/// so `pkexec` only prompts once per operation.
pub fn wrap_nft_privileged_script(nft_bin: &str, nft_script: &str) -> String {
    format!(
        "set -eu\n\
         {nft_bin} -f - <<'DSP_NFT_EOF'\n\
         {nft_script}\
         DSP_NFT_EOF\n\
         printf '\\n{STATE_MARKER}\\n'\n\
         {nft_bin} -j list table inet {NFT_TABLE_NAME} 2>/dev/null || true\n"
    )
}

/// Wraps an `iptables` script + post-apply state verification read into a single shell script.
pub fn wrap_iptables_privileged_script(iptables_bin: &str, body_script: &str) -> String {
    let rewritten = body_script.replace("iptables ", &format!("{iptables_bin} "));
    format!(
        "{rewritten}\
         printf '\\n{STATE_MARKER}\\n'\n\
         {iptables_bin} -S {IPTABLES_CHAIN_NAME} 2>/dev/null || true\n"
    )
}

pub type ParsedFirewallRules = (BTreeMap<String, BTreeSet<Ipv4Addr>>, BTreeSet<String>);

/// Parses `nft -j list table inet deadlock_server_picker` output into `(blocked_by_pop, incomplete_pops)`.
pub fn parse_nft_json(json_str: &str) -> Result<ParsedFirewallRules> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Ok((BTreeMap::new(), BTreeSet::new()));
    }

    let doc: serde_json::Value = serde_json::from_str(trimmed)?;
    let Some(entries) = doc.get("nftables").and_then(|v| v.as_array()) else {
        return Ok((BTreeMap::new(), BTreeSet::new()));
    };

    let mut sets: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut input_refs: BTreeSet<String> = BTreeSet::new();
    let mut output_refs: BTreeSet<String> = BTreeSet::new();

    for entry in entries {
        if let Some(set_obj) = entry.get("set") {
            let table = set_obj.get("table").and_then(|v| v.as_str()).unwrap_or("");
            if table != NFT_TABLE_NAME {
                continue;
            }
            let Some(set_name) = set_obj.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(raw_pop) = set_name.strip_prefix("pop_") else {
                continue;
            };
            let mut ips = BTreeSet::new();
            if let Some(elems) = set_obj.get("elem").and_then(|v| v.as_array()) {
                for el in elems {
                    if let Some(s) = el.as_str() {
                        if let Ok(ip) = s.parse::<Ipv4Addr>() {
                            ips.insert(ip);
                        }
                    } else if let Some(s) = el
                        .get("elem")
                        .and_then(|inner| inner.get("val"))
                        .and_then(|v| v.as_str())
                    {
                        if let Ok(ip) = s.parse::<Ipv4Addr>() {
                            ips.insert(ip);
                        }
                    }
                }
            }
            sets.insert(raw_pop.to_string(), ips);
        }

        if let Some(rule_obj) = entry.get("rule") {
            let table = rule_obj.get("table").and_then(|v| v.as_str()).unwrap_or("");
            if table != NFT_TABLE_NAME {
                continue;
            }
            let chain = rule_obj.get("chain").and_then(|v| v.as_str()).unwrap_or("");
            let Some(exprs) = rule_obj.get("expr").and_then(|v| v.as_array()) else {
                continue;
            };
            for expr in exprs {
                if let Some(set_ref) = expr
                    .get("match")
                    .and_then(|m| m.get("right"))
                    .and_then(|r| r.as_str())
                    .and_then(|s| s.strip_prefix("@pop_"))
                {
                    if chain == "input" {
                        input_refs.insert(set_ref.to_string());
                    } else if chain == "output" {
                        output_refs.insert(set_ref.to_string());
                    }
                }
            }
        }
    }

    let mut incomplete = BTreeSet::new();
    for pop in sets.keys() {
        if !input_refs.contains(pop) || !output_refs.contains(pop) {
            incomplete.insert(pop.clone());
        }
    }

    Ok((sets, incomplete))
}

/// Parses `iptables -S DEADLOCK_SERVER_PICKER` output into `(blocked_by_pop, incomplete_pops)`.
pub fn parse_iptables_rules(output: &str) -> ParsedFirewallRules {
    let mut src_map: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut dst_map: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut all_pops: BTreeSet<String> = BTreeSet::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with(&format!("-A {IPTABLES_CHAIN_NAME} ")) {
            continue;
        }
        if !trimmed.contains("-j DROP") {
            continue;
        }

        let Some(pop_code) = extract_dsp_comment(trimmed) else {
            continue;
        };

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let mut src_ip: Option<Ipv4Addr> = None;
        let mut dst_ip: Option<Ipv4Addr> = None;

        let mut i = 0;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "-s" => {
                    src_ip = parse_ipv4_or_host_cidr(tokens[i + 1]);
                    i += 2;
                }
                "-d" => {
                    dst_ip = parse_ipv4_or_host_cidr(tokens[i + 1]);
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }

        if let Some(ip) = src_ip {
            all_pops.insert(pop_code.clone());
            src_map.entry(pop_code.clone()).or_default().insert(ip);
        }
        if let Some(ip) = dst_ip {
            all_pops.insert(pop_code.clone());
            dst_map.entry(pop_code).or_default().insert(ip);
        }
    }

    let mut blocked_by_pop = BTreeMap::new();
    let mut incomplete_pops = BTreeSet::new();
    for pop in all_pops {
        let s = src_map.remove(&pop).unwrap_or_default();
        let d = dst_map.remove(&pop).unwrap_or_default();
        if s != d {
            incomplete_pops.insert(pop.clone());
        }
        let union: BTreeSet<Ipv4Addr> = s.union(&d).copied().collect();
        if !union.is_empty() {
            blocked_by_pop.insert(pop, union);
        }
    }

    (blocked_by_pop, incomplete_pops)
}

fn parse_ipv4_or_host_cidr(token: &str) -> Option<Ipv4Addr> {
    if let Some(ip_str) = token.strip_suffix("/32") {
        return ip_str.parse::<Ipv4Addr>().ok();
    }
    token.parse::<Ipv4Addr>().ok()
}

fn extract_dsp_comment(line: &str) -> Option<String> {
    let idx = line.find("--comment")?;
    let after = line[idx + "--comment".len()..].trim_start();
    let raw = if let Some(rest) = after.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        after.split_whitespace().next()?
    };
    let pop = raw.strip_prefix("dsp:")?;
    if pop.is_empty() {
        None
    } else {
        Some(pop.to_string())
    }
}
