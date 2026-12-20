use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::{DspError, Result};
use crate::firewall::linux_scripts::{
    generate_iptables_apply_script, generate_iptables_reset_script, generate_nft_apply_script,
    generate_nft_reset_script, parse_iptables_rules, parse_nft_json, wrap_iptables_privileged_script,
    wrap_nft_privileged_script, IPTABLES_CHAIN_NAME, NFT_TABLE_NAME, STATE_MARKER,
};
use crate::firewall::{FirewallBackend, FirewallState, PopBlock};

#[derive(Debug, Clone)]
enum LinuxEngine {
    Nftables { bin: String },
    Iptables { bin: String },
    Unavailable,
}

pub struct LinuxFirewallBackend {
    engine: LinuxEngine,
}

impl LinuxFirewallBackend {
    pub fn detect() -> Self {
        if let Some(bin) = find_binary("nft", &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]) {
            return Self {
                engine: LinuxEngine::Nftables { bin },
            };
        }
        if let Some(bin) = find_binary(
            "iptables",
            &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
        ) {
            return Self {
                engine: LinuxEngine::Iptables { bin },
            };
        }
        Self {
            engine: LinuxEngine::Unavailable,
        }
    }

    fn parse_state_output(&self, stdout: &str) -> Result<FirewallState> {
        let (blocked_by_pop, incomplete_pops) = match &self.engine {
            LinuxEngine::Nftables { .. } => parse_nft_json(stdout)?,
            LinuxEngine::Iptables { .. } => parse_iptables_rules(stdout),
            LinuxEngine::Unavailable => {
                return Err(DspError::BackendUnavailable(
                    "Neither nft nor iptables was found on this system.".to_string(),
                ));
            }
        };
        Ok(FirewallState {
            backend: self.name().to_string(),
            is_elevated: is_root(),
            read_limited: false,
            blocked_by_pop,
            incomplete_pops,
        })
    }

    fn run_read_command(&self, bin: &str, args: &[&str]) -> Result<FirewallState> {
        let output = Command::new(bin).args(args).output()?;
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            return self.parse_state_output(&stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("does not exist")
            || lower.contains("no such file or directory")
            || lower.contains("no chain/target/match")
        {
            return Ok(FirewallState::empty(self.name(), is_root()));
        }
        if lower.contains("operation not permitted")
            || lower.contains("permission denied")
            || lower.contains("must be root")
        {
            let mut st = FirewallState::empty(self.name(), is_root());
            st.read_limited = true;
            return Ok(st);
        }
        Err(DspError::FirewallCommand(stderr.trim().to_string()))
    }

    fn exec_and_verify(&self, wrapped_script: &str) -> Result<FirewallState> {
        let stdout = run_privileged_script(wrapped_script)?;
        let state_slice = stdout
            .split_once(STATE_MARKER)
            .map(|(_, after)| after)
            .unwrap_or(&stdout);
        self.parse_state_output(state_slice)
    }
}

fn find_binary(name: &str, fallbacks: &[&str]) -> Option<String> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate.display().to_string());
            }
        }
    }
    for fb in fallbacks {
        if Path::new(fb).is_file() {
            return Some((*fb).to_string());
        }
    }
    None
}

fn is_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next();
            if let Some(effective) = parts.next() {
                return effective == "0";
            }
        }
    }
    false
}

fn run_privileged_script(script: &str) -> Result<String> {
    let (program, args): (&str, &[&str]) = if is_root() {
        ("sh", &["-s"])
    } else {
        ("pkexec", &["sh", "-s"])
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            DspError::FirewallCommand(format!("Failed to invoke '{program}': {e}"))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }

    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }

    if output.status.code() == Some(126) {
        return Err(DspError::ElevationCancelled);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let msg = if stderr.is_empty() {
        format!("{program} exited with status {}", output.status)
    } else {
        stderr
    };
    Err(DspError::FirewallCommand(msg))
}

impl FirewallBackend for LinuxFirewallBackend {
    fn name(&self) -> &'static str {
        match self.engine {
            LinuxEngine::Nftables { .. } => "linux-nftables",
            LinuxEngine::Iptables { .. } => "linux-iptables",
            LinuxEngine::Unavailable => "linux-unavailable",
        }
    }

    fn is_elevated(&self) -> bool {
        is_root()
    }

    fn read_state(&self) -> Result<FirewallState> {
        match &self.engine {
            LinuxEngine::Nftables { bin } => {
                self.run_read_command(bin, &["-j", "list", "table", "inet", NFT_TABLE_NAME])
            }
            LinuxEngine::Iptables { bin } => {
                self.run_read_command(bin, &["-S", IPTABLES_CHAIN_NAME])
            }
            LinuxEngine::Unavailable => Err(DspError::BackendUnavailable(
                "Neither nft nor iptables was found on this system.".to_string(),
            )),
        }
    }

    fn read_state_privileged(&self) -> Result<FirewallState> {
        let script = match &self.engine {
            LinuxEngine::Nftables { bin } => format!(
                "set -eu\nprintf '{STATE_MARKER}\\n'\n{bin} -j list table inet {NFT_TABLE_NAME} 2>/dev/null || true\n"
            ),
            LinuxEngine::Iptables { bin } => format!(
                "set -eu\nprintf '{STATE_MARKER}\\n'\n{bin} -S {IPTABLES_CHAIN_NAME} 2>/dev/null || true\n"
            ),
            LinuxEngine::Unavailable => {
                return Err(DspError::BackendUnavailable(
                    "Neither nft nor iptables was found on this system.".to_string(),
                ));
            }
        };
        self.exec_and_verify(&script)
    }

    fn apply_blocks(&self, blocks: &[PopBlock]) -> Result<FirewallState> {
        let wrapped = match &self.engine {
            LinuxEngine::Nftables { bin } => {
                let script = generate_nft_apply_script(blocks)?;
                wrap_nft_privileged_script(bin, &script)
            }
            LinuxEngine::Iptables { bin } => {
                let script = generate_iptables_apply_script(blocks)?;
                wrap_iptables_privileged_script(bin, &script)
            }
            LinuxEngine::Unavailable => {
                return Err(DspError::BackendUnavailable(
                    "Neither nft nor iptables was found on this system.".to_string(),
                ));
            }
        };
        self.exec_and_verify(&wrapped)
    }

    fn reset_all(&self) -> Result<FirewallState> {
        let wrapped = match &self.engine {
            LinuxEngine::Nftables { bin } => {
                let script = generate_nft_reset_script();
                wrap_nft_privileged_script(bin, &script)
            }
            LinuxEngine::Iptables { bin } => {
                let script = generate_iptables_reset_script();
                wrap_iptables_privileged_script(bin, &script)
            }
            LinuxEngine::Unavailable => {
                return Err(DspError::BackendUnavailable(
                    "Neither nft nor iptables was found on this system.".to_string(),
                ));
            }
        };
        self.exec_and_verify(&wrapped)
    }

    fn dry_run_commands(&self, blocks: &[PopBlock]) -> Vec<String> {
        match &self.engine {
            LinuxEngine::Nftables { .. } => {
                let header = format!(
                    "[Linux nftables | pkexec single atomic batch | table inet {NFT_TABLE_NAME}]"
                );
                let mut lines = vec![header];
                match generate_nft_apply_script(blocks) {
                    Ok(script) => lines.extend(script.lines().map(|l| l.to_string())),
                    Err(e) => lines.push(format!("ERROR: {e}")),
                }
                lines
            }
            LinuxEngine::Iptables { .. } => {
                let header = format!(
                    "[Linux iptables | pkexec single atomic batch | chain {IPTABLES_CHAIN_NAME}]"
                );
                let mut lines = vec![header];
                match generate_iptables_apply_script(blocks) {
                    Ok(script) => lines.extend(script.lines().map(|l| l.to_string())),
                    Err(e) => lines.push(format!("ERROR: {e}")),
                }
                lines
            }
            LinuxEngine::Unavailable => vec![
                "[Linux firewall unavailable] Neither nft nor iptables found.".to_string(),
            ],
        }
    }

    fn dry_run_reset_commands(&self) -> Vec<String> {
        match &self.engine {
            LinuxEngine::Nftables { .. } => {
                let mut lines = vec![format!(
                    "[Linux nftables | pkexec | delete table inet {NFT_TABLE_NAME}]"
                )];
                lines.extend(generate_nft_reset_script().lines().map(|l| l.to_string()));
                lines
            }
            LinuxEngine::Iptables { .. } => {
                let mut lines = vec![format!(
                    "[Linux iptables | pkexec | remove chain {IPTABLES_CHAIN_NAME}]"
                )];
                lines.extend(
                    generate_iptables_reset_script()
                        .lines()
                        .map(|l| l.to_string()),
                );
                lines
            }
            LinuxEngine::Unavailable => vec![
                "[Linux firewall unavailable] Neither nft nor iptables found.".to_string(),
            ],
        }
    }
}
