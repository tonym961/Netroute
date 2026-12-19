#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use eframe::egui;

mod app;
mod model;
mod net;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 720.0])
            .with_min_inner_size([820.0, 520.0])
            .with_title("NetRoute Manager — rotte & metriche (ZeroTier-aware)")
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png"))
                    .unwrap_or_default(),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "NetRoute Manager",
        options,
        Box::new(|cc| Ok(Box::new(app::NetApp::new(cc)))),
    )
}
