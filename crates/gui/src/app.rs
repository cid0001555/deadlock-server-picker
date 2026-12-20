use std::collections::{BTreeMap, BTreeSet};

use dsp_core::drift::{build_resync_blocks, compute_drift, low_allowed_warning};
use dsp_core::firewall::{FirewallState, PopBlock};
use dsp_core::models::{
    AppConfig, DriftReport, LatencySample, PopInfo, PopStatus, ProbeMethod, Region, SdrCatalog,
    UserPreset, APPID_CS2, APPID_DEADLOCK,
};
use dsp_core::regions::is_na_east_central;
use dsp_core::storage;
use egui::{Align, Color32, Layout, RichText, Stroke};

use crate::theme::{
    ping_color, BG_CARD, BG_CARD_ALT, BORDER, COLOR_DANGER, COLOR_DRIFT, COLOR_INFO, COLOR_OK,
    COLOR_UNBLOCKABLE, COLOR_WARN, TEXT_MUTED, TEXT_PRIMARY,
};
use crate::worker::{BackendWorker, WorkerCommand, WorkerEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMode {
    Region,
    Ping,
    Code,
    Status,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            SortMode::Region => "Region",
            SortMode::Ping => "Ping",
            SortMode::Code => "Code",
            SortMode::Status => "Status",
        }
    }
}

pub struct DeadlockPickerApp {
    worker: BackendWorker,
    config: AppConfig,
    selected_appid: u32,
    catalog: Option<SdrCatalog>,
    fw_state: Option<FirewallState>,
    drift: Option<DriftReport>,
    desired_blocked: BTreeSet<String>,
    pings: BTreeMap<String, LatencySample>,
    is_loading_catalog: bool,
    is_busy_fw: bool,
    is_pinging: bool,
    ping_done: usize,
    ping_total: usize,
    max_ping_input: String,
    preset_name_input: String,
    search_query: String,
    sort_mode: SortMode,
    show_dry_run_modal: bool,
    dry_run_lines: Vec<String>,
    dry_run_blocks: Vec<PopBlock>,
    banner_info: Option<String>,
    banner_error: Option<String>,
}

impl DeadlockPickerApp {
    pub fn new(ctx: egui::Context) -> Self {
        let config = storage::load_config().unwrap_or_default();
        let selected_appid = config.selected_appid;
        let mut pings = BTreeMap::new();
        for (code, &ms) in &config.cached_pings_ms {
            pings.insert(
                code.clone(),
                LatencySample {
                    rtt_ms: ms,
                    method: ProbeMethod::Icmp,
                    is_cached: true,
                },
            );
        }

        let worker = BackendWorker::spawn(ctx);
        worker.send(WorkerCommand::LoadAll {
            appid: selected_appid,
            offline: false,
        });

        Self {
            worker,
            config,
            selected_appid,
            catalog: None,
            fw_state: None,
            drift: None,
            desired_blocked: BTreeSet::new(),
            pings,
            is_loading_catalog: true,
            is_busy_fw: false,
            is_pinging: false,
            ping_done: 0,
            ping_total: 0,
            max_ping_input: "80".to_string(),
            preset_name_input: String::new(),
            search_query: String::new(),
            sort_mode: SortMode::Region,
            show_dry_run_modal: false,
            dry_run_lines: Vec::new(),
            dry_run_blocks: Vec::new(),
            banner_info: None,
            banner_error: None,
        }
    }

    fn recompute_drift(&mut self, reset_desired_to_os: bool) {
        if let (Some(cat), Some(fw)) = (&self.catalog, &self.fw_state) {
            let report = compute_drift(cat, fw);
            if reset_desired_to_os {
                self.desired_blocked = report
                    .statuses
                    .iter()
                    .filter(|(_, s)| s.is_blocked_like())
                    .map(|(k, _)| k.clone())
                    .collect();
            }
            self.drift = Some(report);
        }
    }

    fn process_events(&mut self) {
        while let Some(ev) = self.worker.try_recv() {
            match ev {
                WorkerEvent::CatalogLoaded(Ok(cat)) => {
                    self.is_loading_catalog = false;
                    self.catalog = Some(cat);
                    self.banner_error = None;
                    self.recompute_drift(true);
                }
                WorkerEvent::CatalogLoaded(Err(err)) => {
                    self.is_loading_catalog = false;
                    self.banner_error = Some(format!("Failed to load SDR config: {err}"));
                }
                WorkerEvent::FirewallUpdated(Ok(fw)) => {
                    self.fw_state = Some(fw);
                    self.recompute_drift(true);
                }
                WorkerEvent::FirewallUpdated(Err(err)) => {
                    self.banner_error = Some(format!("Failed to read OS firewall state: {err}"));
                }
                WorkerEvent::PingStarted { total } => {
                    self.is_pinging = true;
                    self.ping_done = 0;
                    self.ping_total = total;
                }
                WorkerEvent::PingProgress { pop_code, sample } => {
                    self.ping_done += 1;
                    if let Some(s) = sample {
                        self.config.cached_pings_ms.insert(pop_code.clone(), s.rtt_ms);
                        self.pings.insert(pop_code, s);
                    }
                }
                WorkerEvent::PingFinished => {
                    self.is_pinging = false;
                    let _ = storage::save_config(&self.config);
                }
                WorkerEvent::OperationSuccess { message, fw_state } => {
                    self.is_busy_fw = false;
                    self.fw_state = Some(fw_state);
                    self.banner_error = None;
                    self.banner_info = Some(message);
                    self.recompute_drift(true);
                }
                WorkerEvent::OperationError(err) => {
                    self.is_busy_fw = false;
                    self.banner_error = Some(err);
                }
            }
        }
    }

    fn current_os_blocked_set(&self) -> BTreeSet<String> {
        self.drift
            .as_ref()
            .map(|d| {
                d.statuses
                    .iter()
                    .filter(|(_, s)| s.is_blocked_like())
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn pending_change_count(&self) -> usize {
        let os_set = self.current_os_blocked_set();
        self.desired_blocked.symmetric_difference(&os_set).count()
    }

    fn desired_allowed_count(&self) -> usize {
        let Some(cat) = &self.catalog else {
            return 0;
        };
        cat.blockable_pops()
            .filter(|p| !self.desired_blocked.contains(&p.code))
            .count()
    }

    fn trigger_refresh(&mut self) {
        self.is_loading_catalog = true;
        self.banner_error = None;
        self.worker.send(WorkerCommand::LoadAll {
            appid: self.selected_appid,
            offline: false,
        });
    }

    fn trigger_ping_all(&mut self) {
        let Some(cat) = &self.catalog else {
            return;
        };
        let targets: Vec<_> = cat
            .blockable_pops()
            .filter_map(|p| {
                let (ip, port) = p.representative_relay()?;
                Some((p.code.clone(), ip, port))
            })
            .collect();
        if !targets.is_empty() {
            self.worker.send(WorkerCommand::PingAll { targets });
        }
    }

    fn open_dry_run(&mut self) {
        let Some(cat) = &self.catalog else {
            return;
        };
        let blocks = cat.build_blocks_for_blocked_codes(&self.desired_blocked);
        self.dry_run_lines = self.worker.dry_run_commands(&blocks);
        self.dry_run_blocks = blocks;
        self.show_dry_run_modal = true;
    }

    fn apply_desired(&mut self) {
        let Some(cat) = &self.catalog else {
            return;
        };
        let blocks = cat.build_blocks_for_blocked_codes(&self.desired_blocked);
        self.is_busy_fw = true;
        self.banner_info = None;
        self.banner_error = None;
        self.worker.send(WorkerCommand::ApplyBlocks { blocks });
    }

    fn apply_preset_allow_predicate<F: Fn(&PopInfo) -> bool>(&mut self, pred: F) {
        let Some(cat) = &self.catalog else {
            return;
        };
        self.desired_blocked.clear();
        for pop in cat.blockable_pops() {
            if !pred(pop) {
                self.desired_blocked.insert(pop.code.clone());
            }
        }
    }

    fn render_top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_bar")
            .frame(egui::Frame::new().fill(BG_CARD).inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Deadlock Server Picker")
                            .strong()
                            .size(16.0)
                            .color(TEXT_PRIMARY),
                    );
                    ui.separator();

                    // Game selector
                    let mut changed_app = None;
                    egui::ComboBox::from_id_salt("game_selector")
                        .selected_text(match self.selected_appid {
                            APPID_DEADLOCK => "Deadlock (1422450)",
                            APPID_CS2 => "CS2 (730)",
                            other => {
                                let _ = other;
                                "Custom"
                            }
                        })
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(
                                    self.selected_appid == APPID_DEADLOCK,
                                    "Deadlock (1422450)",
                                )
                                .clicked()
                            {
                                changed_app = Some(APPID_DEADLOCK);
                            }
                            if ui
                                .selectable_label(self.selected_appid == APPID_CS2, "CS2 (730)")
                                .clicked()
                            {
                                changed_app = Some(APPID_CS2);
                            }
                        });
                    if let Some(app) = changed_app {
                        if app != self.selected_appid {
                            self.selected_appid = app;
                            self.config.selected_appid = app;
                            let _ = storage::save_config(&self.config);
                            self.trigger_refresh();
                        }
                    }

                    if ui
                        .add_enabled(!self.is_loading_catalog, egui::Button::new("Refresh SDR"))
                        .clicked()
                    {
                        self.trigger_refresh();
                    }

                    let ping_label = if self.is_pinging {
                        format!("Pinging {}/{}...", self.ping_done, self.ping_total)
                    } else {
                        "Ping All".to_string()
                    };
                    if ui
                        .add_enabled(
                            !self.is_pinging && self.catalog.is_some(),
                            egui::Button::new(ping_label),
                        )
                        .clicked()
                    {
                        self.trigger_ping_all();
                    }

                    if ui
                        .add_enabled(self.catalog.is_some(), egui::Button::new("Dry Run"))
                        .clicked()
                    {
                        self.open_dry_run();
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let allowed = self.desired_allowed_count();
                        let blocked = self.desired_blocked.len();
                        ui.label(
                            RichText::new(format!("{blocked} Blocked"))
                                .strong()
                                .color(if blocked > 0 { COLOR_DANGER } else { TEXT_MUTED }),
                        );
                        ui.label(RichText::new("/").color(TEXT_MUTED));
                        ui.label(
                            RichText::new(format!("{allowed} Allowed"))
                                .strong()
                                .color(COLOR_OK),
                        );

                        if let Some(cat) = &self.catalog {
                            ui.separator();
                            if cat.is_stale {
                                badge(ui, "STALE CACHE", COLOR_WARN);
                            }
                            ui.label(
                                RichText::new(format!("Rev {}", cat.revision))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                });
            });
    }

    fn render_banners(&mut self, ctx: &egui::Context) {
        let mut do_relaunch_uac = false;
        let mut do_resync = false;
        let mut do_verify_fw = false;
        let mut clear_info = false;
        let mut clear_error = false;

        let drifted_list: Vec<String> = self
            .drift
            .as_ref()
            .map(|d| d.drifted_pops.clone())
            .unwrap_or_default();
        let read_limited = self.fw_state.as_ref().map(|f| f.read_limited).unwrap_or(false);
        let low_allowed_msg = self
            .catalog
            .as_ref()
            .and_then(|_| low_allowed_warning(self.desired_allowed_count()));

        let show_win_banner = cfg!(windows) && !self.worker.is_elevated();
        let show_linux_banner = cfg!(target_os = "linux") && read_limited;

        if !show_win_banner
            && !show_linux_banner
            && drifted_list.is_empty()
            && low_allowed_msg.is_none()
            && self.banner_info.is_none()
            && self.banner_error.is_none()
        {
            return;
        }

        egui::TopBottomPanel::top("banners_panel")
            .frame(egui::Frame::new().fill(crate::theme::BG_MAIN).inner_margin(egui::Margin::symmetric(12, 4)))
            .show(ctx, |ui| {
                if show_win_banner {
                    banner_frame(ui, COLOR_WARN, |ui| {
                        ui.label(
                            RichText::new(
                                "Running without Administrator privileges — reading firewall rules works, applying/resetting requires elevation.",
                            )
                            .color(COLOR_WARN),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Relaunch as Administrator").clicked() {
                                do_relaunch_uac = true;
                            }
                        });
                    });
                }

                if show_linux_banner {
                    banner_frame(ui, COLOR_INFO, |ui| {
                        ui.label(
                            RichText::new(
                                "Unprivileged mode: current firewall table cannot be read without polkit auth.",
                            )
                            .color(COLOR_INFO),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Verify Firewall").clicked() {
                                do_verify_fw = true;
                            }
                        });
                    });
                }

                if !drifted_list.is_empty() {
                    banner_frame(ui, COLOR_DRIFT, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "IP Drift Detected — Valve updated relay IPs for: {}",
                                drifted_list.join(", ")
                            ))
                            .color(COLOR_DRIFT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_enabled(!self.is_busy_fw, egui::Button::new("Resync"))
                                .clicked()
                            {
                                do_resync = true;
                            }
                        });
                    });
                }

                if let Some(msg) = &low_allowed_msg {
                    banner_frame(ui, COLOR_DANGER, |ui| {
                        ui.label(RichText::new(msg).color(COLOR_DANGER));
                    });
                }

                if let Some(err) = &self.banner_error {
                    banner_frame(ui, COLOR_DANGER, |ui| {
                        ui.label(RichText::new(err).color(COLOR_DANGER));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                clear_error = true;
                            }
                        });
                    });
                } else if let Some(info) = &self.banner_info {
                    banner_frame(ui, COLOR_OK, |ui| {
                        ui.label(RichText::new(info).color(COLOR_OK));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                clear_info = true;
                            }
                        });
                    });
                }
            });

        if do_verify_fw {
            self.worker.send(WorkerCommand::VerifyFirewall);
        }
        if do_resync {
            if let (Some(cat), Some(fw)) = (&self.catalog, &self.fw_state) {
                let blocks = build_resync_blocks(cat, fw);
                self.is_busy_fw = true;
                self.worker.send(WorkerCommand::Resync { blocks });
            }
        }
        if clear_info {
            self.banner_info = None;
        }
        if clear_error {
            self.banner_error = None;
        }
        #[cfg(windows)]
        if do_relaunch_uac {
            match dsp_core::firewall::windows::relaunch_elevated() {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.banner_error = Some(format!("UAC relaunch failed: {e}")),
            }
        }
        #[cfg(not(windows))]
        let _ = do_relaunch_uac;
    }

    fn render_presets_and_controls(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("presets_panel")
            .frame(egui::Frame::new().fill(BG_CARD_ALT).inner_margin(egui::Margin::symmetric(12, 6)))
            .show(ctx, |ui| {
                // Row 1: Quick presets & custom presets
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Presets:").color(TEXT_MUTED).small());
                    if ui
                        .add_enabled(self.catalog.is_some(), egui::Button::new("Allow NA Only"))
                        .clicked()
                    {
                        self.apply_preset_allow_predicate(|p| p.region == Region::NorthAmerica);
                    }
                    if ui
                        .add_enabled(
                            self.catalog.is_some(),
                            egui::Button::new("Allow NA East/Central"),
                        )
                        .clicked()
                    {
                        self.apply_preset_allow_predicate(|p| {
                            p.region == Region::NorthAmerica && is_na_east_central(&p.code)
                        });
                    }

                    ui.separator();
                    ui.label("Allow ≤");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.max_ping_input)
                            .desired_width(44.0),
                    );
                    ui.label("ms");
                    if ui
                        .add_enabled(self.catalog.is_some(), egui::Button::new("Select"))
                        .clicked()
                    {
                        if let Ok(limit) = self.max_ping_input.trim().parse::<u32>() {
                            let pings_ref = self.pings.clone();
                            self.apply_preset_allow_predicate(|p| {
                                pings_ref
                                    .get(&p.code)
                                    .map(|s| s.rtt_ms <= limit)
                                    .unwrap_or(false)
                            });
                        }
                    }

                    ui.separator();
                    if ui
                        .add_enabled(!self.is_busy_fw, egui::Button::new("Unblock All"))
                        .clicked()
                    {
                        self.is_busy_fw = true;
                        self.worker.send(WorkerCommand::ResetAll);
                    }

                    // User-saved custom presets
                    if !self.config.custom_presets.is_empty() {
                        ui.separator();
                        let mut load_idx = None;
                        let mut delete_idx = None;
                        for (idx, preset) in self.config.custom_presets.iter().enumerate() {
                            if ui.small_button(&preset.name).clicked() {
                                load_idx = Some(idx);
                            }
                            if ui
                                .small_button("×")
                                .on_hover_text(format!("Delete preset '{}'", preset.name))
                                .clicked()
                            {
                                delete_idx = Some(idx);
                            }
                        }
                        if let Some(i) = load_idx {
                            let allowed: BTreeSet<String> = self.config.custom_presets[i]
                                .allowed_pops
                                .iter()
                                .cloned()
                                .collect();
                            self.apply_preset_allow_predicate(|p| allowed.contains(&p.code));
                        }
                        if let Some(i) = delete_idx {
                            self.config.custom_presets.remove(i);
                            let _ = storage::save_config(&self.config);
                        }
                    }
                });

                ui.add_space(4.0);

                // Row 2: Search, Sort, Save Preset, Apply Changes
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Filter:").color(TEXT_MUTED).small());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text("code, city, or region...")
                            .desired_width(165.0),
                    );
                    ui.separator();
                    ui.label(RichText::new("Sort:").color(TEXT_MUTED).small());
                    for mode in [
                        SortMode::Region,
                        SortMode::Ping,
                        SortMode::Code,
                        SortMode::Status,
                    ] {
                        ui.selectable_value(&mut self.sort_mode, mode, mode.label());
                    }

                    ui.separator();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.preset_name_input)
                            .hint_text("Preset name")
                            .desired_width(105.0),
                    );
                    if ui
                        .add_enabled(
                            !self.preset_name_input.trim().is_empty() && self.catalog.is_some(),
                            egui::Button::new("Save Preset"),
                        )
                        .clicked()
                    {
                        if let Some(cat) = &self.catalog {
                            let name = self.preset_name_input.trim().to_string();
                            let allowed_pops: Vec<String> = cat
                                .blockable_pops()
                                .filter(|p| !self.desired_blocked.contains(&p.code))
                                .map(|p| p.code.clone())
                                .collect();
                            self.config.custom_presets.retain(|p| p.name != name);
                            self.config
                                .custom_presets
                                .push(UserPreset { name, allowed_pops });
                            let _ = storage::save_config(&self.config);
                            self.preset_name_input.clear();
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let pending = self.pending_change_count();
                        let apply_text = if self.is_busy_fw {
                            "Applying...".to_string()
                        } else if pending > 0 {
                            format!("Apply Changes ({pending})")
                        } else {
                            "Apply Changes".to_string()
                        };
                        let apply_btn = egui::Button::new(
                            RichText::new(apply_text)
                                .strong()
                                .color(if pending > 0 { Color32::WHITE } else { TEXT_PRIMARY }),
                        )
                        .fill(if pending > 0 {
                            Color32::from_rgb(0x25, 0x63, 0xEB)
                        } else {
                            BG_CARD
                        });
                        if ui
                            .add_enabled(!self.is_busy_fw && self.catalog.is_some(), apply_btn)
                            .clicked()
                        {
                            self.apply_desired();
                        }
                        if pending > 0 && ui.button("Revert").clicked() {
                            self.desired_blocked = self.current_os_blocked_set();
                        }
                    });
                });
            });
    }

    fn render_footer(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("footer")
            .frame(egui::Frame::new().fill(BG_CARD).inner_margin(egui::Margin::symmetric(12, 6)))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(
                            "Hint: Restart Steam/Deadlock after applying rules. Verify in-game via F7 → net_print_sdr_ping_times and net_connection_status.",
                        )
                        .size(11.5)
                        .color(TEXT_MUTED),
                    );
                    if let Some(fw) = &self.fw_state {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("Backend: {}", fw.backend))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                    }
                });
            });
    }

    fn render_server_list(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(crate::theme::BG_MAIN).inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ctx, |ui| {
                let Some(catalog) = self.catalog.clone() else {
                    ui.centered_and_justified(|ui| {
                        if self.is_loading_catalog {
                            ui.label("Loading Valve SDR configuration...");
                        } else {
                            ui.label("No SDR configuration loaded. Click 'Refresh SDR' to try again.");
                        }
                    });
                    return;
                };

                let query = self.search_query.trim().to_ascii_lowercase();
                let matches_filter = |pop: &PopInfo| -> bool {
                    if query.is_empty() {
                        return true;
                    }
                    pop.code.contains(&query)
                        || pop.desc.to_ascii_lowercase().contains(&query)
                        || pop.region.display_name().to_ascii_lowercase().contains(&query)
                };

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.sort_mode == SortMode::Region {
                            let grouped = catalog.pops_by_region();
                            for region in Region::ALL {
                                let Some(pops) = grouped.get(&region) else {
                                    continue;
                                };
                                let filtered: Vec<PopInfo> = pops
                                    .iter()
                                    .copied()
                                    .filter(|p| matches_filter(p))
                                    .cloned()
                                    .collect();
                                if filtered.is_empty() {
                                    continue;
                                }

                                let blockable_in_region =
                                    filtered.iter().filter(|p| p.is_blockable()).count();
                                let allowed_in_region = filtered
                                    .iter()
                                    .filter(|p| {
                                        p.is_blockable() && !self.desired_blocked.contains(&p.code)
                                    })
                                    .count();

                                let header = format!(
                                    "{} ({allowed_in_region}/{blockable_in_region} allowed)",
                                    region.display_name()
                                );
                                egui::CollapsingHeader::new(RichText::new(header).strong())
                                    .default_open(true)
                                    .id_salt(region.short_code())
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            if ui.small_button("Allow Region").clicked() {
                                                for p in &filtered {
                                                    self.desired_blocked.remove(&p.code);
                                                }
                                            }
                                            if ui.small_button("Block Region").clicked() {
                                                for p in &filtered {
                                                    if p.is_blockable() {
                                                        self.desired_blocked.insert(p.code.clone());
                                                    }
                                                }
                                            }
                                        });
                                        for pop in &filtered {
                                            self.render_pop_row(ui, pop);
                                        }
                                    });
                                ui.add_space(4.0);
                            }
                        } else {
                            let mut flat: Vec<PopInfo> = catalog
                                .pops
                                .values()
                                .filter(|p| matches_filter(p))
                                .cloned()
                                .collect();
                            match self.sort_mode {
                                SortMode::Ping => flat.sort_by_key(|p| {
                                    self.pings
                                        .get(&p.code)
                                        .map(|s| s.rtt_ms)
                                        .unwrap_or(u32::MAX)
                                }),
                                SortMode::Code => flat.sort_by(|a, b| a.code.cmp(&b.code)),
                                SortMode::Status => flat.sort_by(|a, b| {
                                    let rank = |p: &PopInfo| -> u8 {
                                        if !p.is_blockable() {
                                            3
                                        } else if self.desired_blocked.contains(&p.code) {
                                            1
                                        } else {
                                            0
                                        }
                                    };
                                    rank(a).cmp(&rank(b)).then_with(|| a.code.cmp(&b.code))
                                }),
                                SortMode::Region => {}
                            }
                            for pop in &flat {
                                self.render_pop_row(ui, pop);
                            }
                        }
                    });
            });
    }

    fn render_pop_row(&mut self, ui: &mut egui::Ui, pop: &PopInfo) {
        let os_status = self
            .drift
            .as_ref()
            .and_then(|d| d.statuses.get(&pop.code))
            .cloned()
            .unwrap_or(if pop.is_blockable() {
                PopStatus::Allowed
            } else {
                PopStatus::Unblockable
            });

        let mut allowed_checked = !self.desired_blocked.contains(&pop.code);
        let os_allowed = !os_status.is_blocked_like();
        let has_pending = pop.is_blockable() && allowed_checked != os_allowed;

        egui::Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(
                1.0_f32,
                if has_pending { COLOR_INFO } else { BORDER },
            ))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if pop.is_blockable() {
                        if ui.checkbox(&mut allowed_checked, "").changed() {
                            if allowed_checked {
                                self.desired_blocked.remove(&pop.code);
                            } else {
                                self.desired_blocked.insert(pop.code.clone());
                            }
                        }
                    } else {
                        let mut disabled_chk = true;
                        ui.add_enabled(false, egui::Checkbox::new(&mut disabled_chk, ""));
                    }

                    ui.add_sized(
                        [48.0, 18.0],
                        egui::Label::new(RichText::new(&pop.code).monospace().strong()),
                    );

                    ui.label(RichText::new(&pop.desc).color(TEXT_PRIMARY));

                    if pop.is_blockable() {
                        ui.label(
                            RichText::new(format!("({} relays)", pop.relays.len()))
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        badge(ui, "UNBLOCKABLE", COLOR_UNBLOCKABLE);
                        if !pop.route_hints.is_empty() {
                            let hints: Vec<String> = pop
                                .route_hints
                                .iter()
                                .map(|h| format!("{} ~{}ms", h.relay_pop, h.typical_ms))
                                .collect();
                            ui.label(
                                RichText::new(format!("Routes via: {}", hints.join(", ")))
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // Status badge
                        let (label, color, tooltip) = match &os_status {
                            PopStatus::Allowed => ("ALLOWED", COLOR_OK, None),
                            PopStatus::Blocked => ("BLOCKED", COLOR_DANGER, None),
                            PopStatus::Drifted {
                                missing_ips,
                                stale_ips,
                                incomplete_direction,
                            } => (
                                "DRIFTED",
                                COLOR_DRIFT,
                                Some(format!(
                                    "Missing IPs: {}\nStale IPs: {}\nIncomplete direction: {}",
                                    missing_ips.len(),
                                    stale_ips.len(),
                                    incomplete_direction
                                )),
                            ),
                            PopStatus::Unblockable => ("RELAY-LESS", COLOR_UNBLOCKABLE, None),
                        };
                        let resp = badge(ui, label, color);
                        if let Some(tip) = tooltip {
                            resp.on_hover_text(tip);
                        }

                        if has_pending {
                            let pending_lbl = if allowed_checked {
                                "→ ALLOW"
                            } else {
                                "→ BLOCK"
                            };
                            badge(ui, pending_lbl, COLOR_INFO);
                        }

                        // Ping readout
                        if let Some(sample) = self.pings.get(&pop.code) {
                            let text = if sample.is_cached {
                                format!("{} ms (cached)", sample.rtt_ms)
                            } else {
                                format!("{} ms", sample.rtt_ms)
                            };
                            ui.label(
                                RichText::new(text)
                                    .monospace()
                                    .color(ping_color(sample.rtt_ms, sample.is_cached)),
                            )
                            .on_hover_text(format!("Method: {}", sample.method.label()));
                        } else if pop.is_blockable() {
                            ui.label(RichText::new("— ms").monospace().color(TEXT_MUTED));
                        }
                    });
                });
            });
        ui.add_space(2.0);
    }

    fn render_dry_run_modal(&mut self, ctx: &egui::Context) {
        if !self.show_dry_run_modal {
            return;
        }
        let mut open = self.show_dry_run_modal;
        let mut apply_now = false;

        egui::Window::new("Dry Run — Planned Firewall Operations")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(720.0)
            .default_height(420.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "No changes have been applied. Only isolated Deadlock Server Picker rules will be modified.",
                    )
                    .color(TEXT_MUTED),
                );
                ui.add_space(4.0);
                let text = self.dry_run_lines.join("\n");
                egui::ScrollArea::both()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut text.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Copy Commands").clicked() {
                        ctx.copy_text(text.clone());
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(!self.is_busy_fw, egui::Button::new("Apply Now"))
                            .clicked()
                        {
                            apply_now = true;
                        }
                    });
                });
            });

        self.show_dry_run_modal = open;
        if apply_now {
            self.show_dry_run_modal = false;
            self.is_busy_fw = true;
            let blocks = self.dry_run_blocks.clone();
            self.worker.send(WorkerCommand::ApplyBlocks { blocks });
        }
    }
}

impl eframe::App for DeadlockPickerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.process_events();
        self.render_top_bar(ctx);
        self.render_banners(ctx);
        self.render_presets_and_controls(ctx);
        self.render_footer(ctx);
        self.render_server_list(ctx);
        self.render_dry_run_modal(ctx);
    }
}

fn banner_frame(ui: &mut egui::Ui, accent: Color32, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 28))
        .stroke(Stroke::new(1.0_f32, accent))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(add_contents);
        });
    ui.add_space(3.0);
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36))
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.0).strong().color(color));
        })
        .response
}
