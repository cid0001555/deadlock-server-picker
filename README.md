# Deadlock Server Picker

A lightweight, native, cross-platform server picker for **Deadlock** (`1422450`) and **CS2** (`730`) built in Rust (`Windows 10/11` + `Linux`).

**Safety guarantee:** Never touches game files, game memory, or Steam launch options. It strictly manages isolated OS firewall rules targeting Valve's Steam Datagram Relay (SDR) IPv4 addresses.

## Workspace Crates
- `crates/core` (`dsp-core`): Valve SDR config fetcher & OS-dir cache, region classifier, relay-less PoP route hint analysis, bounded async latency prober, IP drift detection, and isolated OS firewall backends (`HNetCfg.FwPolicy2` COM on Windows; `nftables`/`iptables` + `pkexec` on Linux).
- `crates/cli` (`dsp`): Headless CLI supporting `status`, `apply`, `resync`, `reset`, `--region`, `--allow`, `--block`, `--max-ping`, `--app`, `--offline`, `--dry-run`, and `--json`.
- `crates/gui` (`deadlock-picker`): Native `eframe`/`egui` desktop UI running all network, ping, and firewall work off the UI thread.

## Build & Run

### Windows 10/11
Requires the Rust toolchain (MSVC target) and Visual Studio Build Tools.
```powershell
cargo build --workspace --release
# Run CLI (dry-run works without Administrator)
cargo run -p dsp -- status
cargo run -p dsp -- apply --region na --dry-run
# Run GUI (reads firewall unprivileged; shows UAC relaunch banner when applying)
cargo run -p deadlock-picker --release
```

Windows rules are isolated in rule group `DeadlockServerPicker` (`DSP_<pop>_in` / `DSP_<pop>_out`).

### Linux
Requires Rust, `pkexec` (polkit), and `nftables` (preferred) or `iptables` fallback. GUI build requires standard X11/Wayland/GL dev libraries on your distro.
```bash
cargo build --workspace --release
# Run CLI
cargo run -p dsp -- status
cargo run -p dsp -- apply --region na --dry-run
# Run GUI unprivileged (never launch the GUI as root — polkit prompts once per apply/reset)
cargo run -p deadlock-picker --release
```

Linux rules are isolated in `table inet deadlock_server_picker` (`nftables`) or custom chain `DEADLOCK_SERVER_PICKER` (`iptables`). Reset removes only that table/chain and never disturbs Docker, UFW, or existing rules.

## Verify In-Game
After applying firewall rules, restart Steam/Deadlock and open the in-game console (`F7`):
- `net_print_sdr_ping_times`
- `net_connection_status`

## CLI Examples
```bash
dsp status
dsp status --ping
dsp status --offline --json
dsp apply --region na --dry-run
dsp apply --region na --allow fra --max-ping 120 --dry-run
dsp apply --block syd,jnb
dsp resync
dsp reset
```
