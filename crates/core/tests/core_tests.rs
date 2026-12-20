use std::net::Ipv4Addr;

use dsp_core::drift::{build_resync_blocks, compute_drift, low_allowed_warning};
use dsp_core::firewall::linux_scripts::{
    generate_iptables_apply_script, generate_iptables_reset_script, generate_nft_apply_script,
    generate_nft_reset_script, parse_iptables_rules, parse_nft_json, IPTABLES_CHAIN_NAME,
    NFT_TABLE_NAME,
};
use dsp_core::firewall::mock::MockFirewall;
use dsp_core::firewall::{parse_windows_remote_addresses, validate_pop_code, FirewallBackend, PopBlock};
use dsp_core::models::{PopStatus, Region, APPID_DEADLOCK};
use dsp_core::prober::{
    build_icmp_echo_request, internet_checksum, parse_icmp_echo_reply, ICMP_PAYLOAD_MAGIC,
};
use dsp_core::regions::{classify_pop, is_na_east_central};
use dsp_core::sdr::parse_sdr_json;

const SAMPLE_SDR_JSON: &str = r#"{
  "revision": 1797464577,
  "success": true,
  "certs": ["ignored-future-field"],
  "unknown_top_level": {"foo": 123},
  "pops": {
    "iad": {
      "desc": "Sterling (Virginia)",
      "geo": [-77.43, 39.01],
      "partners": 1,
      "tier": 1,
      "extra_pop_field": true,
      "relays": [
        {"ipv4": "162.254.192.88", "port_range": [27015, 27140], "extra": "ok"},
        {"ipv4": "162.254.192.89", "port_range": [27015, 27140]}
      ]
    },
    "sea": {
      "desc": "Seattle (Washington)",
      "geo": [-122.33, 47.61],
      "relays": [
        {"ipv4": "162.254.192.1", "port_range": [27015, 27140]}
      ]
    },
    "eat": {
      "aliases": ["mwh"],
      "desc": "Wenatchee (Washington)",
      "geo": [-120.32, 47.47],
      "partners": 3,
      "tier": 1
    },
    "hel": {
      "aliases": ["helm"],
      "desc": "Hetzner Helsinki (Finland)",
      "geo": [24.85, 60.11],
      "partners": 1,
      "tier": 1
    },
    "dsto": {
      "desc": "Datapacket Stockholm (Sweden)",
      "geo": [37.62, 55.75],
      "partners": 1,
      "tier": 1
    },
    "sto": {
      "desc": "Stockholm - Kista (Sweden)",
      "geo": [17.90, 59.40],
      "relays": [
        {"ipv4": "162.254.199.10", "port_range": [27015, 27140]}
      ]
    },
    "dhel": {
      "desc": "Datapacket Helsinki (Finland)",
      "geo": [24.85, 60.11],
      "relays": [
        {"ipv4": "185.25.182.1", "port_range": [27015, 27140]}
      ]
    },
    "fsn": {
      "desc": "Hetzner Falkenstein (Germany)",
      "geo": [12.37, 50.48],
      "partners": 1,
      "tier": 1
    },
    "fra": {
      "desc": "Frankfurt (Germany)",
      "geo": [8.68, 50.12],
      "relays": [
        {"ipv4": "162.254.197.10", "port_range": [27015, 27140]}
      ]
    },
    "dfra": {
      "desc": "Datapacket Frankfurt (Germany)",
      "geo": [50.11, 8.68],
      "relays": [
        {"ipv4": "185.25.182.50", "port_range": [27015, 27140]}
      ]
    },
    "dlhr": {
      "desc": "Datapacket London (England)",
      "geo": [51.51, 0.12],
      "relays": [
        {"ipv4": "185.25.182.60", "port_range": [27015, 27140]}
      ]
    },
    "dvie": {
      "desc": "Datapacket Vienna (Austria)",
      "geo": [48.21, 16.36],
      "relays": [
        {"ipv4": "185.25.182.70", "port_range": [27015, 27140]}
      ]
    },
    "mad": {
      "desc": "Madrid (Spain)",
      "geo": [3.34, 40.23],
      "relays": [
        {"ipv4": "155.133.249.10", "port_range": [27015, 27140]}
      ]
    }
  },
  "typical_pings": [
    ["eat", "sea", 3],
    ["eat", "iad", 55],
    ["hel", "dsto", 17],
    ["dhel", "hel", 0],
    ["hel", "sto", 7],
    ["fra", "fsn", 5],
    ["dfra", "fsn", 5],
    ["dsto", "sto", 12],
    ["dsto", "fra", 40]
  ]
}"#;

#[test]
fn parses_sdr_json_and_relayless_route_hints() {
    let cat = parse_sdr_json(APPID_DEADLOCK, SAMPLE_SDR_JSON, 1700000000, false, false)
        .expect("should parse sample SDR JSON ignoring unknown fields");

    assert_eq!(cat.revision, 1797464577);
    assert!(cat.pops["iad"].is_blockable());
    assert_eq!(cat.pops["iad"].relays.len(), 2);

    // Relay-less PoPs are preserved and marked unblockable.
    assert!(!cat.pops["eat"].is_blockable());
    assert!(!cat.pops["hel"].is_blockable());
    assert!(!cat.pops["dsto"].is_blockable());
    assert!(!cat.pops["fsn"].is_blockable());

    // eat routes via sea (3ms) then iad (55ms)
    let eat_hints = &cat.pops["eat"].route_hints;
    assert_eq!(eat_hints.len(), 2);
    assert_eq!(eat_hints[0].relay_pop, "sea");
    assert_eq!(eat_hints[0].typical_ms, 3);
    assert_eq!(eat_hints[1].relay_pop, "iad");

    // hel MUST NOT list relay-less dsto in route_hints
    let hel_hints = &cat.pops["hel"].route_hints;
    assert_eq!(hel_hints.len(), 2);
    assert_eq!(hel_hints[0].relay_pop, "dhel");
    assert_eq!(hel_hints[1].relay_pop, "sto");
    assert!(hel_hints.iter().all(|h| h.relay_pop != "dsto"));

    // fsn routes via dfra and fra
    let fsn_hints = &cat.pops["fsn"].route_hints;
    assert_eq!(fsn_hints.len(), 2);
    assert!(fsn_hints.iter().any(|h| h.relay_pop == "fra"));
    assert!(fsn_hints.iter().any(|h| h.relay_pop == "dfra"));
}

#[test]
fn region_classification_handles_swapped_geo_and_fallback() {
    // Known PoPs with swapped/bad coordinates in Valve's SDR config
    assert_eq!(classify_pop("dfra", Some([50.11, 8.68])), Region::Europe);
    assert_eq!(classify_pop("dlhr", Some([51.51, 0.12])), Region::Europe);
    assert_eq!(classify_pop("dvie", Some([48.21, 16.36])), Region::Europe);
    assert_eq!(classify_pop("dsto", Some([37.62, 55.75])), Region::Europe);
    assert_eq!(classify_pop("mad", Some([3.34, 40.23])), Region::Europe);

    // Known PoPs across all 7 regions
    assert_eq!(classify_pop("iad", None), Region::NorthAmerica);
    assert_eq!(classify_pop("gru", None), Region::SouthAmerica);
    assert_eq!(classify_pop("fra", None), Region::Europe);
    assert_eq!(classify_pop("tyo", None), Region::Asia);
    assert_eq!(classify_pop("syd", None), Region::Oceania);
    assert_eq!(classify_pop("gum", None), Region::Oceania);
    assert_eq!(classify_pop("dxb", None), Region::MiddleEast);
    assert_eq!(classify_pop("jnb", None), Region::Africa);

    // NA East/Central distinction
    assert!(is_na_east_central("iad"));
    assert!(is_na_east_central("ord"));
    assert!(is_na_east_central("dfw"));
    assert!(!is_na_east_central("sea"));
    assert!(!is_na_east_central("lax"));

    // Coordinate fallback for unknown future PoPs
    assert_eq!(classify_pop("zzz1", Some([-100.0, 40.0])), Region::NorthAmerica);
    assert_eq!(classify_pop("zzz2", Some([-55.0, -25.0])), Region::SouthAmerica);
    assert_eq!(classify_pop("zzz3", Some([10.0, 50.0])), Region::Europe);
    assert_eq!(classify_pop("zzz4", Some([135.0, 35.0])), Region::Asia);
    assert_eq!(classify_pop("zzz5", Some([150.0, -33.0])), Region::Oceania);
    assert_eq!(classify_pop("zzz6", Some([46.7, 24.7])), Region::MiddleEast);
    assert_eq!(classify_pop("zzz7", Some([28.0, -26.0])), Region::Africa);
}

#[test]
fn drift_detection_and_resync_preserve_blocked_pops() {
    let cat = parse_sdr_json(APPID_DEADLOCK, SAMPLE_SDR_JSON, 1700000000, false, false).unwrap();
    let fw = MockFirewall::new("test-mock");

    // Block fra accurately, iad with drifted IPs (stale + missing), sea with missing direction, and orphaned pop 'old'
    fw.inject_raw_state("fra", ["162.254.197.10".parse().unwrap()], false);
    fw.inject_raw_state("iad", ["162.254.192.88".parse().unwrap(), "1.2.3.4".parse().unwrap()], false);
    fw.inject_raw_state("sea", ["162.254.192.1".parse().unwrap()], true);
    fw.inject_raw_state("old", ["9.9.9.9".parse().unwrap()], false);

    let state = fw.read_state().unwrap();
    let report = compute_drift(&cat, &state);

    assert_eq!(report.statuses["fra"], PopStatus::Blocked);
    assert_eq!(report.statuses["sto"], PopStatus::Allowed);
    assert_eq!(report.statuses["eat"], PopStatus::Unblockable);
    assert_eq!(report.orphaned_pops, vec!["old".to_string()]);
    assert!(report.drifted_pops.contains(&"iad".to_string()));
    assert!(report.drifted_pops.contains(&"sea".to_string()));

    match &report.statuses["iad"] {
        PopStatus::Drifted {
            missing_ips,
            stale_ips,
            incomplete_direction,
        } => {
            assert_eq!(missing_ips, &vec!["162.254.192.89".parse::<Ipv4Addr>().unwrap()]);
            assert_eq!(stale_ips, &vec!["1.2.3.4".parse::<Ipv4Addr>().unwrap()]);
            assert!(!incomplete_direction);
        }
        other => panic!("expected Drifted for iad, got {other:?}"),
    }

    match &report.statuses["sea"] {
        PopStatus::Drifted {
            incomplete_direction, ..
        } => assert!(*incomplete_direction),
        other => panic!("expected Drifted for sea, got {other:?}"),
    }

    // Resync updates iad/sea to catalog IPs, keeps fra blocked, drops orphan 'old', leaves sto allowed.
    let resync_blocks = build_resync_blocks(&cat, &state);
    let after = fw.apply_blocks(&resync_blocks).unwrap();
    let after_report = compute_drift(&cat, &after);

    assert!(after_report.drifted_pops.is_empty());
    assert!(after_report.orphaned_pops.is_empty());
    assert_eq!(after_report.statuses["fra"], PopStatus::Blocked);
    assert_eq!(after_report.statuses["iad"], PopStatus::Blocked);
    assert_eq!(after_report.statuses["sea"], PopStatus::Blocked);
    assert_eq!(after_report.statuses["sto"], PopStatus::Allowed);

    // Low allowed warning check
    assert!(low_allowed_warning(0).is_some());
    assert!(low_allowed_warning(1).is_some());
    assert!(low_allowed_warning(2).is_none());

    // Reset clears everything cleanly
    let reset_state = fw.reset_all().unwrap();
    assert!(reset_state.blocked_by_pop.is_empty());
}

#[test]
fn nftables_script_generation_and_json_roundtrip() {
    let blocks = vec![
        PopBlock {
            pop_code: "iad".to_string(),
            ips: vec!["162.254.192.89".parse().unwrap(), "162.254.192.88".parse().unwrap()],
        },
        PopBlock {
            pop_code: "fra".to_string(),
            ips: vec!["162.254.197.10".parse().unwrap()],
        },
    ];

    let apply = generate_nft_apply_script(&blocks).unwrap();
    assert!(!apply.contains("flush ruleset"));
    assert!(apply.contains(&format!("add table inet {NFT_TABLE_NAME}")));
    assert!(apply.contains(&format!("flush table inet {NFT_TABLE_NAME}")));
    assert!(apply.contains("set pop_fra"));
    assert!(apply.contains("set pop_iad"));
    assert!(apply.contains("elements = { 162.254.192.88, 162.254.192.89 }"));
    assert!(apply.contains("ip saddr @pop_iad drop"));
    assert!(apply.contains("ip daddr @pop_iad drop"));

    let reset = generate_nft_reset_script();
    assert!(!reset.contains("flush ruleset"));
    assert!(reset.contains(&format!("delete table inet {NFT_TABLE_NAME}")));

    // Empty apply delegates to reset
    assert_eq!(generate_nft_apply_script(&[]).unwrap(), reset);

    // Parse nft -j JSON including one complete PoP (iad) and one incomplete PoP (fra missing output)
    let mock_nft_json = r#"{
      "nftables": [
        {"set": {"family": "inet", "name": "pop_iad", "table": "deadlock_server_picker", "elem": ["162.254.192.88", "162.254.192.89"]}},
        {"set": {"family": "inet", "name": "pop_fra", "table": "deadlock_server_picker", "elem": ["162.254.197.10"]}},
        {"set": {"family": "inet", "name": "docker_other", "table": "other_table", "elem": ["10.0.0.1"]}},
        {"rule": {"family": "inet", "table": "deadlock_server_picker", "chain": "input", "expr": [{"match": {"right": "@pop_iad"}}]}},
        {"rule": {"family": "inet", "table": "deadlock_server_picker", "chain": "output", "expr": [{"match": {"right": "@pop_iad"}}]}},
        {"rule": {"family": "inet", "table": "deadlock_server_picker", "chain": "input", "expr": [{"match": {"right": "@pop_fra"}}]}}
      ]
    }"#;

    let (parsed, incomplete) = parse_nft_json(mock_nft_json).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed["iad"].len(), 2);
    assert!(parsed.contains_key("fra"));
    assert!(!incomplete.contains("iad"));
    assert!(incomplete.contains("fra"));
}

#[test]
fn iptables_script_generation_and_rule_parsing() {
    let blocks = vec![PopBlock {
        pop_code: "iad".to_string(),
        ips: vec!["162.254.192.88".parse().unwrap()],
    }];

    let apply = generate_iptables_apply_script(&blocks).unwrap();
    assert!(!apply.contains("iptables -F\n"));
    assert!(apply.contains(&format!("iptables -F {IPTABLES_CHAIN_NAME}")));
    assert!(apply.contains(&format!(
        "iptables -C INPUT -j {IPTABLES_CHAIN_NAME} 2>/dev/null || iptables -I INPUT 1 -j {IPTABLES_CHAIN_NAME}"
    )));
    assert!(apply.contains("-s 162.254.192.88/32 -m comment --comment \"dsp:iad\" -j DROP"));
    assert!(apply.contains("-d 162.254.192.88/32 -m comment --comment \"dsp:iad\" -j DROP"));

    let reset = generate_iptables_reset_script();
    assert!(reset.contains(&format!("iptables -D INPUT -j {IPTABLES_CHAIN_NAME}")));
    assert!(reset.contains(&format!("iptables -D OUTPUT -j {IPTABLES_CHAIN_NAME}")));
    assert!(reset.contains(&format!("iptables -X {IPTABLES_CHAIN_NAME}")));

    let sample_output = "\
-N DEADLOCK_SERVER_PICKER
-A DEADLOCK_SERVER_PICKER -s 162.254.192.88/32 -m comment --comment \"dsp:iad\" -j DROP
-A DEADLOCK_SERVER_PICKER -d 162.254.192.88/32 -m comment --comment \"dsp:iad\" -j DROP
-A DEADLOCK_SERVER_PICKER -s 162.254.197.10/32 -m comment --comment dsp:fra -j DROP
";
    let (parsed, incomplete) = parse_iptables_rules(sample_output);
    assert_eq!(parsed["iad"].len(), 1);
    assert_eq!(parsed["fra"].len(), 1);
    assert!(!incomplete.contains("iad"));
    assert!(incomplete.contains("fra"));
}

#[test]
fn windows_remote_addresses_and_pop_validation() {
    let raw = "162.254.192.88/255.255.255.255, 162.254.192.89/32, 162.254.192.102-162.254.192.102, 162.254.192.103, *";
    let ips = parse_windows_remote_addresses(raw);
    assert_eq!(ips.len(), 4);
    assert!(ips.contains(&"162.254.192.88".parse().unwrap()));
    assert!(ips.contains(&"162.254.192.89".parse().unwrap()));
    assert!(ips.contains(&"162.254.192.102".parse().unwrap()));
    assert!(ips.contains(&"162.254.192.103".parse().unwrap()));

    assert!(validate_pop_code("iad").is_ok());
    assert!(validate_pop_code("sto2").is_ok());
    assert!(validate_pop_code("test_pop-1").is_ok());
    assert!(validate_pop_code("").is_err());
    assert!(validate_pop_code("bad;rm -rf /").is_err());
    assert!(validate_pop_code("UPPER").is_err());
}

#[test]
fn icmp_packet_checksum_and_reply_matching() {
    let req = build_icmp_echo_request(0x1234, 7, &ICMP_PAYLOAD_MAGIC);
    assert_eq!(req[0], 8);
    assert_eq!(internet_checksum(&req), 0);

    // Simulate a reply where the kernel rewrote ICMP ID to 0xBEEF (Linux SOCK_DGRAM behavior).
    let mut reply = req;
    reply[0] = 0; // Echo Reply
    reply[2] = 0;
    reply[3] = 0;
    reply[4..6].copy_from_slice(&0xBEEFu16.to_be_bytes());
    let csum = internet_checksum(&reply);
    reply[2..4].copy_from_slice(&csum.to_be_bytes());

    assert!(parse_icmp_echo_reply(&reply, 7, &ICMP_PAYLOAD_MAGIC));
    assert!(!parse_icmp_echo_reply(&reply, 8, &ICMP_PAYLOAD_MAGIC));
    assert!(!parse_icmp_echo_reply(&reply, 7, b"WRONGMAG"));
}
