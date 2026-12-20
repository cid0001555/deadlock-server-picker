#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod theme;
mod worker;

use app::DeadlockPickerApp;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::WARN.into()),
        )
        .init();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Deadlock Server Picker")
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Deadlock Server Picker",
        native_options,
        Box::new(|cc| {
            theme::apply_dark_theme(&cc.egui_ctx);
            Ok(Box::new(DeadlockPickerApp::new(cc.egui_ctx.clone())))
        }),
    )
}
