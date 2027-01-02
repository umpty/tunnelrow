//! What the window can ask for.

use anyhow::{Context, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use tauri::WebviewWindow;
use tunnelrow_client::add;
use tunnelrow_client::bring::{Outcome, Wish, bring};
use tunnelrow_client::files::{self, Files};
use tunnelrow_client::service;
use tunnelrow_core::control::{Reply, Request};
use tunnelrow_core::import::LARGEST_FILE;
use tunnelrow_core::kind::Question;
use tunnelrow_core::text::{Name, shown};
use zeroize::Zeroizing;

/// Does one thing on a thread that may wait.
pub(crate) async fn run(name: &str, input: Value) -> Result<Value, String> {
    let name = name.to_owned();
    let done = tauri::async_runtime::spawn_blocking(move || act(&name, &input)).await;
    match done {
        Ok(result) => result.map_err(|error| format!("{error:#}")),
        Err(error) => Err(error.to_string()),
    }
}

fn act(name: &str, input: &Value) -> anyhow::Result<Value> {
    let field = |field: &str| input.get(field).cloned().unwrap_or_default();
    let text = |name: &str| input[name].as_str().unwrap_or_default().to_owned();
    match name {
        "news" => Ok(news()),
        "settings" => {
            let (settings, version) = service::settings()?;
            Ok(json!({ "settings": settings, "version": version }))
        }
        "arrange" => done(&Request::Arrange {
            settings: serde_json::from_value(field("settings"))?,
            version: serde_json::from_value(field("version"))?,
        }),
        "on" => done(&Request::On {
            names: serde_json::from_value(field("names"))?,
        }),
        "off" => done(&Request::Off {
            names: serde_json::from_value(field("names"))?,
        }),
        "all-off" => done(&Request::AllOff {}),
        "add" => done(&add::from_form(input, false)?),
        "change" => done(&add::from_form(input, true)?),
        "form" => match service::ask(&Request::Form {
            name: text("name").parse()?,
        })? {
            Reply::Form { profile, kept } => {
                let mut form = add::to_form(&profile)?;
                form["kept"] = json!(kept);
                Ok(form)
            }
            other => refused(other),
        },
        "remove" => done(&Request::Remove {
            name: text("name").parse()?,
        }),
        "answer" => done(&Request::Answer {
            name: text("name").parse()?,
            number: serde_json::from_value(field("number"))?,
            answer: serde_json::from_value(field("answer"))?,
        }),
        "browse" => {
            let (name, number) = (text("name"), field("number"));
            let asked = service::status()?.lines.into_iter().find_map(|line| {
                line.asked
                    .filter(|asked| asked.name.as_str() == name && json!(asked.number) == number)
            });
            match asked.map(|asked| asked.question.checked()) {
                Some(Ok(Question::Browser { address })) => browse(&address).map(|()| Value::Null),
                _ => bail!("this is not asked any more"),
            }
        }
        "which" => {
            let address = text("address")
                .parse()
                .context("an address looks like 192.0.2.7")?;
            match service::ask(&Request::Which { address })? {
                Reply::Which(answer) => Ok(json!(answer)),
                other => refused(other),
            }
        }
        "exit" => match service::ask(&Request::Exit {
            name: text("name").parse()?,
        })? {
            Reply::Exit { address } => Ok(json!({ "address": address })),
            other => refused(other),
        },
        "bring" => Ok(json!(take(&serde_json::from_value::<Vec<String>>(field(
            "paths"
        ))?))),
        "paste" => {
            let text = Zeroizing::new(text("text").into_bytes());
            if text.len() > LARGEST_FILE {
                bail!("this is too long for a VPN file");
            }
            let name: Name = input["name"].as_str().unwrap_or_default().parse()?;
            let files = Files::alone(name.to_string(), text);
            Ok(json!(bring(&files, &Wish::default())))
        }
        "install" => install().map(|()| Value::Null),
        "open-internet" => open_internet().map(|()| Value::Null),
        _ => bail!("unknown call"),
    }
}

fn refused(reply: Reply) -> anyhow::Result<Value> {
    match reply {
        Reply::Refused { reason } => bail!("{reason}"),
        _ => bail!("the service gave an answer to something else"),
    }
}

fn done(request: &Request) -> anyhow::Result<Value> {
    service::order(request).map(|()| Value::Null)
}

fn news() -> Value {
    let (status, trouble) = match service::status() {
        Ok(status) => (Some(status), None),
        Err(error) if service::missing(&error) => (None, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    json!({ "version": env!("CARGO_PKG_VERSION"), "held": status.is_none() && service::holds(), "kinds": add::KINDS, "changes": add::CHANGES, "status": status, "trouble": trouble })
}

/// Reads what was dropped or chosen. A path that cannot be read is an outcome like the others.
fn take(paths: &[String]) -> Vec<Outcome> {
    paths
        .iter()
        .flat_map(|path| match files::read(path) {
            Ok(found) if found.found.is_empty() => vec![failed(path, "no file of a VPN in it")],
            Ok(found) => bring(&found, &Wish::default()),
            Err(error) => vec![failed(path, &format!("{error:#}"))],
        })
        .collect()
}

fn failed(path: &str, problem: &str) -> Outcome {
    Outcome {
        file: shown(path),
        added: None,
        left_out: Vec::new(),
        problem: Some(problem.to_owned()),
    }
}

/// Opens the dialog of the system for files.
pub(crate) async fn choose(window: &WebviewWindow) -> Result<Vec<PathBuf>, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let parent = window.clone();
    // The dialog of macOS can only be made on the main thread.
    let opened = window.run_on_main_thread(move || {
        let dialog = rfd::AsyncFileDialog::new()
            .set_parent(&parent)
            .add_filter("VPN", &["conf", "ovpn", "zip"]);
        let _ = sender.send(dialog.pick_files());
    });
    opened.map_err(|error| error.to_string())?;
    let waiting = tauri::async_runtime::spawn_blocking(move || receiver.recv()).await;
    match waiting {
        Ok(Ok(dialog)) => Ok(dialog
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|file| file.path().to_owned())
            .collect()),
        _ => Err("the dialog did not open".to_owned()),
    }
}

/// Opens an address that was checked to be one of the web.
fn browse(address: &str) -> anyhow::Result<()> {
    let tool = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else if cfg!(windows) {
        "explorer.exe"
    } else {
        "xdg-open"
    };
    let status = std::process::Command::new(tool).arg(address).status();
    // The one of Windows says that it failed also when it did not.
    if !cfg!(windows) && !status.context(tool)?.success() {
        bail!("no browser could be opened");
    }
    Ok(())
}

/// The program for the command line, which is next to this one in every package.
fn companion() -> anyhow::Result<PathBuf> {
    let place = std::env::current_exe()?
        .with_file_name(format!("tunnelrow{}", std::env::consts::EXE_SUFFIX));
    if !place.is_file() {
        bail!("the program tunnelrow is not next to this one");
    }
    Ok(place)
}

/// Asks the system for the password once, and lets the command line install the service.
#[cfg(unix)]
fn install() -> anyhow::Result<()> {
    let owner = nix::unistd::getuid().to_string();
    as_root(
        &["service", "install", "--owner", &owner],
        "install its service",
        "the service was not installed",
    )
}

/// Gives the internet back when the service holds it closed and does not answer.
#[cfg(unix)]
pub(crate) fn open_internet() -> anyhow::Result<()> {
    as_root(
        &["service", "open"],
        "open the internet again",
        "the internet was not opened",
    )
}

/// Asks the system for the password once, and lets the command line do something that needs root. `why` is for the
/// person who is asked.
#[cfg(unix)]
fn as_root(arguments: &[&str], why: &str, failed: &str) -> anyhow::Result<()> {
    use std::process::Command;
    let program = companion()?;
    #[cfg(target_os = "macos")]
    let output = {
        const SCRIPT: &str = "on run argv\nset wish to \"\"\nrepeat with part in rest of argv\nset wish to wish & quoted form of (contents of part) & \" \"\nend repeat\ndo shell script wish with prompt \"tunnelrow wants to \" & (item 1 of argv) & \".\" with administrator privileges\nend run";
        Command::new("/usr/bin/osascript")
            .args(["-e", SCRIPT, why])
            .arg(program)
            .args(arguments)
            .output()?
    };
    // Root cannot look inside the mount of an AppImage, so it gets a copy from a place of this user.
    #[cfg(not(target_os = "macos"))]
    let output = {
        let _ = why;
        let (_place, program) = outside_mount(program)?;
        Command::new("pkexec")
            .arg(program)
            .args(arguments)
            .output()
            .context("pkexec")?
    };
    if output.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    // The number of macOS for a dialog that was closed, and that of pkexec.
    if said.contains("-128") || output.status.code() == Some(126) {
        bail!("{failed}");
    }
    bail!("{failed}: {}", shown(said.trim()))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn outside_mount(program: PathBuf) -> anyhow::Result<(Option<tempfile::TempDir>, PathBuf)> {
    if std::env::var_os("APPIMAGE").is_none() {
        return Ok((None, program));
    }
    let place = tempfile::tempdir()?;
    let copy = place.path().join("tunnelrow");
    std::fs::copy(&program, &copy)?;
    Ok((Some(place), copy))
}

#[cfg(not(unix))]
pub(crate) fn open_internet() -> anyhow::Result<()> {
    install()
}

#[cfg(not(unix))]
fn install() -> anyhow::Result<()> {
    let _ = companion()?;
    bail!("tunnelrow does not run on this system yet")
}
