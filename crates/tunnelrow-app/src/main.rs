#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! The window and the menu in the bar. Everything that needs root is asked of the service.

mod calls;
#[cfg(target_os = "linux")]
mod single;
mod tray;

use serde_json::{Value, json};
use std::error::Error;
use std::io::Write;
use std::process::ExitCode;
use tauri::{
    AppHandle, DragDropEvent, Manager, RunEvent, Url, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};

const WINDOW: &str = "main";

/// The only thing the window can reach.
#[tauri::command]
async fn call(window: WebviewWindow, name: String, input: Value) -> Result<Value, String> {
    if name == "choose" {
        let paths = calls::choose(&window).await?;
        return calls::run("bring", json!({ "paths": paths })).await;
    }
    calls::run(&name, input).await
}

/// Only the interface itself is ever shown.
fn is_own(url: &Url) -> bool {
    matches!(
        (url.scheme(), url.host_str()),
        ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
    )
}

#[cfg(target_os = "macos")]
fn be_seen(app: &AppHandle, seen: bool) {
    use tauri::ActivationPolicy::{Accessory, Regular};
    let _ = app.set_activation_policy(if seen { Regular } else { Accessory });
}

#[cfg(not(target_os = "macos"))]
fn be_seen(_: &AppHandle, _: bool) {}

fn show(app: &AppHandle) -> tauri::Result<()> {
    be_seen(app, true);
    if let Some(window) = app.get_webview_window(WINDOW) {
        window.show()?;
        window.unminimize()?;
        return window.set_focus();
    }
    let window = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::default())
        .title("tunnelrow")
        .inner_size(860.0, 600.0)
        .min_inner_size(390.0, 360.0)
        .on_navigation(is_own)
        .build()?;
    let dropped = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
            let paths: Vec<String> = paths
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            // JSON is also a value in the language of the page.
            let _ = dropped.eval(format!(
                "dispatchEvent(new CustomEvent('dropped', {{ detail: {} }}))",
                json!(paths)
            ));
        }
    });
    Ok(())
}

/// The menu at the top of the screen. Without Edit in it, copying and pasting by key would not work.
#[cfg(target_os = "macos")]
fn menu(app: &AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder, SubmenuBuilder};
    let quit = MenuItemBuilder::with_id("quit", "Quit tunnelrow")
        .accelerator("Cmd+Q")
        .build(app)?;
    let program = SubmenuBuilder::new(app, "tunnelrow")
        .about(None)
        .separator()
        .services()
        .separator()
        .hide()
        .hide_others()
        .show_all()
        .separator()
        .item(&quit)
        .build()?;
    let edit = SubmenuBuilder::new(app, "Edit")
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .build()?;
    let window = SubmenuBuilder::new(app, "Window")
        .minimize()
        .close_window()
        .build()?;
    MenuBuilder::new(app)
        .items(&[&program, &edit, &window])
        .build()
}

fn report(result: tauri::Result<()>) {
    if let Err(error) = result {
        let _ = writeln!(std::io::stderr().lock(), "tunnelrow: {error}");
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "linux")]
    let listener = match single::start()? {
        single::Start::First(listener) => listener,
        single::Start::Second => return Ok(()),
    };
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.menu(menu);
    let app = builder
        .on_menu_event(|app, event| tray::choose(app, event.id().as_ref()))
        .invoke_handler(tauri::generate_handler![call])
        .setup(move |app| {
            #[cfg(target_os = "linux")]
            if let Some(listener) = listener {
                let handle = app.handle().clone();
                single::listen(listener, move || {
                    let window = handle.clone();
                    let _ = handle.run_on_main_thread(move || report(show(&window)));
                });
            }
            tray::start(app.handle())?;
            show(app.handle())?;
            Ok(())
        })
        .build(tauri::generate_context!())?;
    app.run(|app, event| match event {
        // The program goes on in the bar. Only Quit ends it.
        RunEvent::ExitRequested {
            code: None, api, ..
        } => {
            api.prevent_exit();
            be_seen(app, false);
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => report(show(app)),
        _ => {}
    });
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        let _ = writeln!(std::io::stdout(), "tunnelrow {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "tunnelrow: {error}");
            ExitCode::FAILURE
        }
    }
}
