use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;

use dsp_core::firewall::{default_backend, FirewallBackend, FirewallState, PopBlock};
use dsp_core::models::{LatencySample, SdrCatalog};
use dsp_core::prober::probe_pops_bounded;
use dsp_core::sdr::fetch_sdr_catalog;
use tokio::sync::mpsc;

pub enum WorkerCommand {
    LoadAll { appid: u32, offline: bool },
    PingAll { targets: Vec<(String, Ipv4Addr, u16)> },
    ApplyBlocks { blocks: Vec<PopBlock> },
    Resync { blocks: Vec<PopBlock> },
    ResetAll,
    VerifyFirewall,
}

pub enum WorkerEvent {
    CatalogLoaded(Result<SdrCatalog, String>),
    FirewallUpdated(Result<FirewallState, String>),
    PingStarted { total: usize },
    PingProgress {
        pop_code: String,
        sample: Option<LatencySample>,
    },
    PingFinished,
    OperationSuccess {
        message: String,
        fw_state: FirewallState,
    },
    OperationError(String),
}

pub struct BackendWorker {
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    evt_rx: mpsc::UnboundedReceiver<WorkerEvent>,
    backend: Arc<dyn FirewallBackend>,
}

impl BackendWorker {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel::<WorkerEvent>();
        let backend: Arc<dyn FirewallBackend> = Arc::from(default_backend());
        let backend_thread = Arc::clone(&backend);

        thread::Builder::new()
            .name("dsp-tokio-worker".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("failed to start tokio runtime");

                rt.block_on(async move {
                    while let Some(cmd) = cmd_rx.recv().await {
                        let evt_tx = evt_tx.clone();
                        let ctx = ctx.clone();
                        let backend = Arc::clone(&backend_thread);

                        let emit = move |ev: WorkerEvent| {
                            let _ = evt_tx.send(ev);
                            ctx.request_repaint();
                        };

                        match cmd {
                            WorkerCommand::LoadAll { appid, offline } => {
                                let emit_cat = emit.clone();
                                let emit_fw = emit.clone();
                                let fw_backend = Arc::clone(&backend);

                                tokio::spawn(async move {
                                    let res = fetch_sdr_catalog(appid, offline)
                                        .await
                                        .map_err(|e| e.to_string());
                                    emit_cat(WorkerEvent::CatalogLoaded(res));
                                });

                                tokio::task::spawn_blocking(move || {
                                    let res = fw_backend.read_state().map_err(|e| e.to_string());
                                    emit_fw(WorkerEvent::FirewallUpdated(res));
                                });
                            }
                            WorkerCommand::PingAll { targets } => {
                                let total = targets.len();
                                emit(WorkerEvent::PingStarted { total });

                                let (prog_tx, mut prog_rx) =
                                    mpsc::unbounded_channel::<(String, Option<LatencySample>)>();
                                let emit_prog = emit.clone();
                                tokio::spawn(async move {
                                    while let Some((pop_code, sample)) = prog_rx.recv().await {
                                        emit_prog(WorkerEvent::PingProgress { pop_code, sample });
                                    }
                                });

                                let emit_done = emit.clone();
                                tokio::spawn(async move {
                                    let _ = probe_pops_bounded(targets, Some(prog_tx)).await;
                                    emit_done(WorkerEvent::PingFinished);
                                });
                            }
                            WorkerCommand::ApplyBlocks { blocks } => {
                                let emit_op = emit.clone();
                                let count = blocks.len();
                                tokio::task::spawn_blocking(move || {
                                    match backend.apply_blocks(&blocks) {
                                        Ok(fw_state) => emit_op(WorkerEvent::OperationSuccess {
                                            message: format!(
                                                "Applied and verified firewall rules ({count} PoP(s) blocked)."
                                            ),
                                            fw_state,
                                        }),
                                        Err(e) => emit_op(WorkerEvent::OperationError(e.to_string())),
                                    }
                                });
                            }
                            WorkerCommand::Resync { blocks } => {
                                let emit_op = emit.clone();
                                let count = blocks.len();
                                tokio::task::spawn_blocking(move || {
                                    match backend.apply_blocks(&blocks) {
                                        Ok(fw_state) => emit_op(WorkerEvent::OperationSuccess {
                                            message: format!(
                                                "Resynced and verified {count} blocked PoP(s) to current SDR revision."
                                            ),
                                            fw_state,
                                        }),
                                        Err(e) => emit_op(WorkerEvent::OperationError(e.to_string())),
                                    }
                                });
                            }
                            WorkerCommand::ResetAll => {
                                let emit_op = emit.clone();
                                tokio::task::spawn_blocking(move || match backend.reset_all() {
                                    Ok(fw_state) => emit_op(WorkerEvent::OperationSuccess {
                                        message: "All Deadlock Server Picker firewall rules removed and verified.".to_string(),
                                        fw_state,
                                    }),
                                    Err(e) => emit_op(WorkerEvent::OperationError(e.to_string())),
                                });
                            }
                            WorkerCommand::VerifyFirewall => {
                                let emit_fw = emit.clone();
                                tokio::task::spawn_blocking(move || {
                                    let res = backend
                                        .read_state_privileged()
                                        .map_err(|e| e.to_string());
                                    emit_fw(WorkerEvent::FirewallUpdated(res));
                                });
                            }
                        }
                    }
                });
            })
            .expect("failed to spawn worker thread");

        Self {
            cmd_tx,
            evt_rx,
            backend,
        }
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn try_recv(&mut self) -> Option<WorkerEvent> {
        self.evt_rx.try_recv().ok()
    }

    pub fn is_elevated(&self) -> bool {
        self.backend.is_elevated()
    }

    pub fn dry_run_commands(&self, blocks: &[PopBlock]) -> Vec<String> {
        self.backend.dry_run_commands(blocks)
    }
}
