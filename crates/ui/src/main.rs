//! User interface. Runs without administrator rights and contains no network
//! code; everything goes through the service.
#![windows_subsystem = "windows"]

mod alerts;
mod backend;
mod client;
mod controller;
mod demo;
mod icons;
mod offers;
mod prefs;
mod tray;
mod win;

use std::cell::Cell;
use std::sync::Arc;

use slint::winit_030::winit::platform::windows::WindowAttributesExtWindows;
use slint::{CloseRequestResponse, ComponentHandle, ModelRc, SharedString, VecModel};

use backend::{Backend, BackendEvent, Sink};
use controller::Controller;

slint::include_modules!();

thread_local! {
    /// Set while a popup is being created and shown.
    static OPENING_POPUP: Cell<bool> = const { Cell::new(false) };
}

/// Windows created inside `f` appear without taking the keyboard focus.
fn as_popup<T>(f: impl FnOnce() -> T) -> T {
    OPENING_POPUP.set(true);
    let result = f();
    OPENING_POPUP.set(false);
    result
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let demo = has("--demo");

    let _instance = if demo {
        None
    } else {
        match win::single_instance() {
            Some(i) => Some(i),
            None => {
                // Started by hand, so the user wants to see the window.
                if !has("--minimized") {
                    win::show_first_instance();
                }
                return Ok(());
            }
        }
    };

    // The demo shows made-up events, which would only confuse in a log.
    if !demo {
        let _ = vpn_log::dir_beside_exe().and_then(|dir| vpn_log::to_file(&dir, "ui"));
    }

    slint::BackendSelector::new()
        .backend_name("winit".into())
        .with_winit_window_attributes_hook(|attrs| {
            if OPENING_POPUP.get() {
                attrs.with_active(false).with_skip_taskbar(true)
            } else {
                attrs
            }
        })
        .select()?;

    let window = MainWindow::new()?;
    let app = window.global::<App>();
    app.set_version(env!("CARGO_PKG_VERSION").into());
    app.set_demo(demo);
    if demo {
        let scenes: Vec<SharedString> = demo::SCENES.iter().map(|s| (*s).into()).collect();
        app.set_demo_scenes(ModelRc::new(VecModel::from(scenes)));
    }

    let tray = tray::Tray::new(|a| controller::post(move |c| c.on_tray(a))).ok();
    // Without a tray icon there would be no way to bring the window back.
    let has_tray = tray.is_some();
    window.window().on_close_requested(move || {
        if !has_tray {
            let _ = slint::quit_event_loop();
        }
        CloseRequestResponse::HideWindow
    });
    if !has("--minimized") || !has_tray {
        window.show()?;
    }

    let sink: Sink = Arc::new(|e: BackendEvent| controller::post(move |c| c.on_event(e)));
    let backend: Box<dyn Backend> = if demo {
        Box::new(demo::Demo::new(sink))
    } else {
        // The permission prompt must not appear out of nowhere.
        Box::new(client::Client::start(sink, !has("--minimized"))?)
    };
    let weak = window.as_weak();
    let _controller = Controller::start(window, backend, tray);
    if !demo {
        win::on_second_start(|| controller::post(|c| c.open_window()))?;
    }
    // `--demo --scene=3` opens a particular situation, for screenshots.
    if demo
        && let Some(n) = args.iter().find_map(|a| a.strip_prefix("--scene="))
        && let (Ok(n), Some(w)) = (n.parse(), weak.upgrade())
    {
        w.global::<App>().invoke_demo_scene(n);
    }
    slint::run_event_loop_until_quit()?;
    Controller::stop();
    tracing::info!("interface closed");
    Ok(())
}
