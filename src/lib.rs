//! Connection Manager. The desktop and browser versions start in [`run`]; on
//! Android the system loads this as a library and calls `android_main`.
#![cfg_attr(lite, allow(dead_code, unused_imports))]

#[cfg(target_os = "android")]
mod android;
mod app;
mod fonts;
mod gcm_import;
mod mobaxterm;
mod putty;
#[cfg(lite)]
mod remote;
mod sftp;
mod shortcuts;
mod terminal;
mod x11;

#[cfg(lite)]
use connection_manager_core::telnet;
use connection_manager_core::{config, engine, launch, tunnel};

#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
const USAGE: &str = "usage: connection-manager [SESSION | [proto://][user@]host[:port]]...

Opens a tab for each argument: the name of a saved session, or an address
in quick-connect form (ssh is the default protocol).";

#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
pub fn run() -> eframe::Result {
    if let Some(code) = launch::askpass() {
        std::process::exit(code);
    }
    env_logger::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("connection-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let store = match config::Store::load_default() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connection-manager: cannot load configuration: {e:#}");
            std::process::exit(1);
        }
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Connection Manager")
            .with_app_id("connection-manager")
            .with_inner_size(if cfg!(mobile) {
                [411.0, 860.0]
            } else {
                [1200.0, 760.0]
            })
            .with_min_inner_size(if cfg!(mobile) {
                [320.0, 400.0]
            } else {
                [640.0, 400.0]
            })
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../packaging/connection-manager.png"
                ))
                .unwrap_or_default(),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "connection-manager",
        options,
        Box::new(|cc| {
            let mut app = app::App::new(cc, store);
            app.open_args(&args);
            Ok(Box::new(app))
        }),
    )
}

/// The browser build: draw into the page's canvas. Sessions are kept in the
/// browser's localStorage; SSH and Telnet go through a WebSocket relay.
#[cfg(target_arch = "wasm32")]
pub fn run() {
    use wasm_bindgen::JsCast as _;
    eframe::WebLogger::init(log::LevelFilter::Info).ok();
    wasm_bindgen_futures::spawn_local(async {
        let document = web_sys::window()
            .and_then(|w| w.document())
            .expect("no document");
        let canvas = document
            .get_element_by_id("app")
            .and_then(|e| e.dyn_into::<web_sys::HtmlCanvasElement>().ok())
            .expect("no <canvas id=\"app\">");
        let result = eframe::WebRunner::new()
            .start(
                canvas,
                eframe::WebOptions::default(),
                Box::new(|cc| {
                    let store = config::Store::load_default()
                        .map_err(|e| format!("cannot load settings: {e:#}"))?;
                    Ok(Box::new(app::App::new(cc, store)))
                }),
            )
            .await;
        if let Err(e) = result {
            remote::show_fatal(&format!("Connection Manager could not start: {e:?}"));
        }
    });
}
