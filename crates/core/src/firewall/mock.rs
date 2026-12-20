use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;

use crate::error::Result;
use crate::firewall::{validate_pop_code, FirewallBackend, FirewallState, PopBlock};

#[derive(Debug, Default)]
struct MockInner {
    blocked_by_pop: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    incomplete_pops: BTreeSet<String>,
}

pub struct MockFirewall {
    label: &'static str,
    inner: Mutex<MockInner>,
}

impl MockFirewall {
    pub fn new(label: &'static str) -> Self {
        Self {
            label,
            inner: Mutex::new(MockInner::default()),
        }
    }

    pub fn inject_raw_state(
        &self,
        pop_code: &str,
        ips: impl IntoIterator<Item = Ipv4Addr>,
        incomplete: bool,
    ) {
        let mut inner = self.inner.lock().expect("mock firewall mutex poisoned");
        inner
            .blocked_by_pop
            .insert(pop_code.to_string(), ips.into_iter().collect());
        if incomplete {
            inner.incomplete_pops.insert(pop_code.to_string());
        } else {
            inner.incomplete_pops.remove(pop_code);
        }
    }

    pub fn set_incomplete(&self, pop_code: &str, incomplete: bool) {
        let mut inner = self.inner.lock().expect("mock firewall mutex poisoned");
        if incomplete {
            inner.incomplete_pops.insert(pop_code.to_string());
        } else {
            inner.incomplete_pops.remove(pop_code);
        }
    }
}

impl Default for MockFirewall {
    fn default() -> Self {
        Self::new("mock")
    }
}

impl FirewallBackend for MockFirewall {
    fn name(&self) -> &'static str {
        self.label
    }

    fn is_elevated(&self) -> bool {
        true
    }

    fn read_state(&self) -> Result<FirewallState> {
        let inner = self.inner.lock().expect("mock firewall mutex poisoned");
        Ok(FirewallState {
            backend: self.label.to_string(),
            is_elevated: true,
            read_limited: false,
            blocked_by_pop: inner.blocked_by_pop.clone(),
            incomplete_pops: inner.incomplete_pops.clone(),
        })
    }

    fn apply_blocks(&self, blocks: &[PopBlock]) -> Result<FirewallState> {
        let mut next = BTreeMap::new();
        for block in blocks {
            validate_pop_code(&block.pop_code)?;
            if !block.ips.is_empty() {
                next.insert(
                    block.pop_code.clone(),
                    block.ips.iter().copied().collect::<BTreeSet<_>>(),
                );
            }
        }
        {
            let mut inner = self.inner.lock().expect("mock firewall mutex poisoned");
            inner.blocked_by_pop = next;
            inner.incomplete_pops.clear();
        }
        self.read_state()
    }

    fn reset_all(&self) -> Result<FirewallState> {
        {
            let mut inner = self.inner.lock().expect("mock firewall mutex poisoned");
            inner.blocked_by_pop.clear();
            inner.incomplete_pops.clear();
        }
        self.read_state()
    }

    fn dry_run_commands(&self, blocks: &[PopBlock]) -> Vec<String> {
        if blocks.is_empty() {
            return self.dry_run_reset_commands();
        }
        let mut lines = vec![format!("[{}] Replace all DSP-managed rules:", self.label)];
        for block in blocks {
            let ips: Vec<String> = block.ips.iter().map(|ip| ip.to_string()).collect();
            lines.push(format!(
                "  BLOCK {} ({} IPs): {}",
                block.pop_code,
                ips.len(),
                ips.join(", ")
            ));
        }
        lines
    }

    fn dry_run_reset_commands(&self) -> Vec<String> {
        vec![format!("[{}] Remove all DSP-managed rules", self.label)]
    }
}
