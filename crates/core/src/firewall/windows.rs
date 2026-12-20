use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use windows::core::{w, Interface, BSTR, HSTRING, PCWSTR, VARIANT};
use windows::Win32::Foundation::{CloseHandle, HANDLE, RPC_E_CHANGED_MODE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::error::{DspError, Result};
use crate::firewall::{
    parse_windows_remote_addresses, validate_pop_code, FirewallBackend, FirewallState, PopBlock,
};

pub const WINDOWS_RULE_GROUP: &str = "DeadlockServerPicker";

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(Self { should_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized COM in another apartment model; do not call CoUninitialize.
            Ok(Self { should_uninit: false })
        } else {
            Err(DspError::WindowsCom(format!("CoInitializeEx failed: {hr:?}")))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Relaunches the current executable elevated via Windows UAC (`runas`).
pub fn relaunch_elevated() -> Result<()> {
    let exe = std::env::current_exe()?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                a
            }
        })
        .collect();
    let exe_h = HSTRING::from(exe.as_os_str());
    let args_joined = args.join(" ");
    let args_h = HSTRING::from(args_joined.as_str());

    let params = if args_joined.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR::from_raw(args_h.as_ptr())
    };

    let res = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &exe_h,
            params,
            None,
            SW_SHOWNORMAL,
        )
    };
    if res.0 as isize > 32 {
        Ok(())
    } else {
        Err(DspError::ElevationCancelled)
    }
}

fn open_fw_rules() -> Result<INetFwRules> {
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| DspError::WindowsCom(format!("CoCreateInstance(NetFwPolicy2): {e}")))?;
    unsafe { policy.Rules() }.map_err(|e| DspError::WindowsCom(format!("INetFwPolicy2::Rules: {e}")))
}

fn for_each_rule<F: FnMut(INetFwRule)>(rules: &INetFwRules, mut f: F) -> Result<()> {
    let unknown = unsafe { rules._NewEnum() }
        .map_err(|e| DspError::WindowsCom(format!("INetFwRules::_NewEnum: {e}")))?;
    let enumerator: IEnumVARIANT = unknown
        .cast()
        .map_err(|e| DspError::WindowsCom(format!("cast IEnumVARIANT: {e}")))?;

    loop {
        let mut variants = [VARIANT::default()];
        let mut fetched = 0u32;
        let hr = unsafe { enumerator.Next(&mut variants, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }
        let variant = &variants[0];
        let rule_res = IDispatch::try_from(variant)
            .ok()
            .and_then(|d| d.cast::<INetFwRule>().ok())
            .or_else(|| {
                windows::core::IUnknown::try_from(variant)
                    .ok()
                    .and_then(|u| u.cast::<INetFwRule>().ok())
            });
        if let Some(rule) = rule_res {
            f(rule);
        }
    }
    Ok(())
}

fn is_dsp_rule(rule: &INetFwRule) -> bool {
    let Ok(grouping) = (unsafe { rule.Grouping() }) else {
        return false;
    };
    grouping == WINDOWS_RULE_GROUP
}

fn parse_rule_name(name: &str) -> Option<(String, bool)> {
    let rest = name.strip_prefix("DSP_")?;
    if let Some(pop) = rest.strip_suffix("_in") {
        if !pop.is_empty() {
            return Some((pop.to_ascii_lowercase(), true));
        }
    }
    if let Some(pop) = rest.strip_suffix("_out") {
        if !pop.is_empty() {
            return Some((pop.to_ascii_lowercase(), false));
        }
    }
    None
}

fn remove_all_dsp_rules(rules: &INetFwRules) -> Result<()> {
    let mut to_remove: Vec<BSTR> = Vec::new();
    for_each_rule(rules, |rule| {
        if is_dsp_rule(&rule) {
            if let Ok(name) = unsafe { rule.Name() } {
                to_remove.push(name);
            }
        }
    })?;

    for name in to_remove {
        let name_str = name.to_string();
        unsafe { rules.Remove(&name) }.map_err(|e| {
            DspError::WindowsCom(format!("Failed removing firewall rule '{name_str}': {e}"))
        })?;
    }
    Ok(())
}

fn rule_name(pop_code: &str, inbound: bool) -> String {
    if inbound {
        format!("DSP_{pop_code}_in")
    } else {
        format!("DSP_{pop_code}_out")
    }
}

fn add_pop_rule(rules: &INetFwRules, pop_code: &str, ips: &[Ipv4Addr], inbound: bool) -> Result<()> {
    let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| DspError::WindowsCom(format!("CoCreateInstance(NetFwRule): {e}")))?;

    let name = BSTR::from(rule_name(pop_code, inbound));
    let dir_label = if inbound { "inbound" } else { "outbound" };
    let desc = BSTR::from(format!(
        "Deadlock Server Picker isolated {dir_label} block for Valve SDR PoP '{pop_code}'"
    ));
    let group = BSTR::from(WINDOWS_RULE_GROUP);
    let addr_list = BSTR::from(
        ips.iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );
    let direction = if inbound {
        NET_FW_RULE_DIR_IN
    } else {
        NET_FW_RULE_DIR_OUT
    };

    unsafe {
        rule.SetName(&name)
            .map_err(|e| DspError::WindowsCom(format!("SetName: {e}")))?;
        rule.SetDescription(&desc)
            .map_err(|e| DspError::WindowsCom(format!("SetDescription: {e}")))?;
        rule.SetGrouping(&group)
            .map_err(|e| DspError::WindowsCom(format!("SetGrouping: {e}")))?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
            .map_err(|e| DspError::WindowsCom(format!("SetProtocol: {e}")))?;
        rule.SetDirection(direction)
            .map_err(|e| DspError::WindowsCom(format!("SetDirection: {e}")))?;
        rule.SetAction(NET_FW_ACTION_BLOCK)
            .map_err(|e| DspError::WindowsCom(format!("SetAction: {e}")))?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
            .map_err(|e| DspError::WindowsCom(format!("SetProfiles: {e}")))?;
        rule.SetRemoteAddresses(&addr_list)
            .map_err(|e| DspError::WindowsCom(format!("SetRemoteAddresses: {e}")))?;
        rule.SetEnabled(VARIANT_TRUE)
            .map_err(|e| DspError::WindowsCom(format!("SetEnabled: {e}")))?;
        rules
            .Add(&rule)
            .map_err(|e| DspError::WindowsCom(format!("INetFwRules::Add({}): {e}", name)))?;
    }

    Ok(())
}

pub struct WindowsFirewallBackend;

impl WindowsFirewallBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsFirewallBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for WindowsFirewallBackend {
    fn name(&self) -> &'static str {
        "windows-firewall-com"
    }

    fn is_elevated(&self) -> bool {
        is_process_elevated()
    }

    fn read_state(&self) -> Result<FirewallState> {
        let _com = ComGuard::init()?;
        let rules = open_fw_rules()?;

        let mut in_map: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        let mut out_map: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        let mut all_pops: BTreeSet<String> = BTreeSet::new();

        for_each_rule(&rules, |rule| {
            if !is_dsp_rule(&rule) {
                return;
            }
            let Ok(enabled) = (unsafe { rule.Enabled() }) else {
                return;
            };
            if enabled != VARIANT_TRUE {
                return;
            }
            let Ok(action) = (unsafe { rule.Action() }) else {
                return;
            };
            if action != NET_FW_ACTION_BLOCK {
                return;
            }
            let Ok(name) = (unsafe { rule.Name() }) else {
                return;
            };
            let Some((pop_code, is_inbound)) = parse_rule_name(&name.to_string()) else {
                return;
            };
            let Ok(remote) = (unsafe { rule.RemoteAddresses() }) else {
                return;
            };
            let ips = parse_windows_remote_addresses(&remote.to_string());
            if ips.is_empty() {
                return;
            }
            all_pops.insert(pop_code.clone());
            if is_inbound {
                in_map.entry(pop_code).or_default().extend(ips);
            } else {
                out_map.entry(pop_code).or_default().extend(ips);
            }
        })?;

        let mut blocked_by_pop = BTreeMap::new();
        let mut incomplete_pops = BTreeSet::new();

        for pop in all_pops {
            let in_ips = in_map.remove(&pop).unwrap_or_default();
            let out_ips = out_map.remove(&pop).unwrap_or_default();
            if in_ips.is_empty() || out_ips.is_empty() || in_ips != out_ips {
                incomplete_pops.insert(pop.clone());
            }
            let union: BTreeSet<Ipv4Addr> = in_ips.union(&out_ips).copied().collect();
            if !union.is_empty() {
                blocked_by_pop.insert(pop, union);
            }
        }

        Ok(FirewallState {
            backend: self.name().to_string(),
            is_elevated: self.is_elevated(),
            read_limited: false,
            blocked_by_pop,
            incomplete_pops,
        })
    }

    fn apply_blocks(&self, blocks: &[PopBlock]) -> Result<FirewallState> {
        if !self.is_elevated() {
            return Err(DspError::ElevationRequired(
                "Run as Administrator to add or remove Windows Firewall rules.".to_string(),
            ));
        }

        let mut normalized: Vec<(String, Vec<Ipv4Addr>)> = Vec::with_capacity(blocks.len());
        for block in blocks {
            validate_pop_code(&block.pop_code)?;
            if block.ips.is_empty() {
                continue;
            }
            let mut ips: Vec<Ipv4Addr> = block
                .ips
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            ips.sort();
            normalized.push((block.pop_code.clone(), ips));
        }
        normalized.sort_by(|a, b| a.0.cmp(&b.0));

        {
            let _com = ComGuard::init()?;
            let rules = open_fw_rules()?;
            // Only remove rules inside our dedicated rule group — never global firewall resets.
            remove_all_dsp_rules(&rules)?;
            for (code, ips) in &normalized {
                add_pop_rule(&rules, code, ips, true)?;
                add_pop_rule(&rules, code, ips, false)?;
            }
        }

        // Always read back live OS state to verify.
        self.read_state()
    }

    fn reset_all(&self) -> Result<FirewallState> {
        if !self.is_elevated() {
            return Err(DspError::ElevationRequired(
                "Run as Administrator to remove Windows Firewall rules.".to_string(),
            ));
        }
        {
            let _com = ComGuard::init()?;
            let rules = open_fw_rules()?;
            remove_all_dsp_rules(&rules)?;
        }
        self.read_state()
    }

    fn dry_run_commands(&self, blocks: &[PopBlock]) -> Vec<String> {
        let mut lines = vec![format!(
            "[Windows Firewall COM HNetCfg.FwPolicy2 | Group: {WINDOWS_RULE_GROUP}]"
        )];
        lines.push(format!(
            "REMOVE existing rules where Grouping == \"{WINDOWS_RULE_GROUP}\""
        ));
        if blocks.is_empty() {
            lines.push("  (no new block rules to add — all Valve SDR PoPs allowed)".to_string());
            return lines;
        }
        let mut sorted: Vec<&PopBlock> = blocks.iter().filter(|b| !b.ips.is_empty()).collect();
        sorted.sort_by(|a, b| a.pop_code.cmp(&b.pop_code));
        for block in sorted {
            let mut ips: Vec<Ipv4Addr> = block
                .ips
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            ips.sort();
            let joined = ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(",");
            lines.push(format!(
                "ADD {} (Dir=In,  Action=Block, Protocol=Any, Profiles=All, RemoteAddresses={joined})",
                rule_name(&block.pop_code, true)
            ));
            lines.push(format!(
                "ADD {} (Dir=Out, Action=Block, Protocol=Any, Profiles=All, RemoteAddresses={joined})",
                rule_name(&block.pop_code, false)
            ));
        }
        lines
    }

    fn dry_run_reset_commands(&self) -> Vec<String> {
        vec![
            format!("[Windows Firewall COM HNetCfg.FwPolicy2 | Group: {WINDOWS_RULE_GROUP}]"),
            format!("REMOVE all rules where Grouping == \"{WINDOWS_RULE_GROUP}\""),
        ]
    }
}
