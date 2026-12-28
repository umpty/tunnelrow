//! The menu in the bar of the system.

use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{
    CheckMenuItem, CheckMenuItemBuilder, Menu, MenuBuilder, MenuItemBuilder, SubmenuBuilder,
};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Wry};
use tunnelrow_client::service;
use tunnelrow_core::control::{Condition, Line, Request};
use tunnelrow_core::text::Name;

const LOOK: Duration = Duration::from_secs(2);
/// Before the name of a VPN, so that no name can be one of the other items.
const VPN: &str = "vpn:";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    Off,
    On,
    Lost,
}

/// One VPN or chain, with the part of the menu that it belongs to.
#[derive(Clone, PartialEq, Eq)]
struct Item {
    name: String,
    group: String,
    condition: Condition,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    No,
    /// The service does not answer.
    Dead,
    /// The service cannot read its files, which the window explains.
    Closed,
}

/// What the menu shows. It is only made again when this changes, because that closes an open menu.
#[derive(Clone, PartialEq, Eq)]
struct Shown {
    items: Vec<Item>,
    runs: bool,
    /// Nothing gets out, and no VPN is why: the service is dead or cannot read its files.
    held: Held,
}

impl Shown {
    fn now() -> Self {
        let item = |line: Line| Item {
            group: if line.hops.is_empty() {
                line.group.map_or_else(|| "VPNs".to_owned(), String::from)
            } else {
                "Chains".to_owned()
            },
            name: line.name.to_string(),
            condition: line.condition,
        };
        match service::status() {
            Ok(status) => Self {
                held: if status.closed {
                    Held::Closed
                } else {
                    Held::No
                },
                items: status.lines.into_iter().map(item).collect(),
                runs: true,
            },
            Err(_) => Self {
                held: if service::holds() {
                    Held::Dead
                } else {
                    Held::No
                },
                items: Vec::new(),
                runs: false,
            },
        }
    }

    fn on(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .filter(|item| item.condition != Condition::Off)
    }

    /// The chains, then each service by its name.
    fn groups(&self) -> Vec<&str> {
        let mut groups: Vec<&str> = self.items.iter().map(|item| item.group.as_str()).collect();
        groups.sort_unstable_by_key(|group| (*group != "Chains", *group));
        groups.dedup();
        groups
    }

    /// In words how it is, for the first line of the menu.
    fn summary(&self) -> String {
        if self.held != Held::No {
            return "tunnelrow holds the internet closed".to_owned();
        }
        if !self.runs {
            return "The service does not run".to_owned();
        }
        let works = self
            .on()
            .filter(|item| item.condition == Condition::On)
            .count();
        let not = self.on().count() - works;
        match (works, not) {
            (0, 0) => "All off".to_owned(),
            (works, 0) => format!("{works} on"),
            (works, not) => format!("{works} on, {not} not connected"),
        }
    }

    fn look(&self) -> Look {
        if self.held != Held::No {
            return Look::Lost;
        }
        let has = |wanted| self.items.iter().any(|item| item.condition == wanted);
        let broken = [
            Condition::Lost,
            Condition::Waiting,
            Condition::Asks,
            Condition::Ended,
        ];
        if broken.into_iter().any(has) {
            Look::Lost
        } else if has(Condition::On) {
            Look::On
        } else {
            Look::Off
        }
    }
}

fn picture(look: Look) -> tauri::Result<Image<'static>> {
    Image::from_bytes(match look {
        Look::Off => include_bytes!("../icons/tray-off.png"),
        Look::On => include_bytes!("../icons/tray-on.png"),
        Look::Lost => include_bytes!("../icons/tray-lost.png"),
    })
}

fn state(condition: Condition) -> &'static str {
    match condition {
        Condition::Off | Condition::On => "",
        Condition::Waiting => " (no network)",
        Condition::LookingUp | Condition::Connecting => " (connecting)",
        Condition::Lost => " (no answer)",
        Condition::Asks => " (waits for you)",
        Condition::Ended => " (ended)",
    }
}

fn entry(app: &AppHandle, item: &Item) -> tauri::Result<CheckMenuItem<Wry>> {
    let text = format!("{}{}", item.name.replace('&', "&&"), state(item.condition));
    CheckMenuItemBuilder::with_id(format!("{VPN}{}", item.name), text)
        .checked(item.condition != Condition::Off)
        .build(app)
}

/// What is on first, then everything by service, then the rest.
fn menu(app: &AppHandle, shown: &Shown) -> tauri::Result<Menu<Wry>> {
    let words = MenuItemBuilder::new(shown.summary())
        .enabled(false)
        .build(app)?;
    let mut menu = MenuBuilder::new(app).item(&words);
    if shown.held == Held::Dead {
        menu =
            menu.item(&MenuItemBuilder::with_id("release", "Open the Internet Again").build(app)?);
    }
    for item in shown.on() {
        menu = menu.item(&entry(app, item)?);
    }
    menu = menu.separator();
    for group in shown.groups() {
        let mut part = SubmenuBuilder::new(app, group.replace('&', "&&"));
        for item in shown.items.iter().filter(|item| item.group == group) {
            part = part.item(&entry(app, item)?);
        }
        menu = menu.item(&part.build()?);
    }
    if !shown.items.is_empty() {
        menu = menu.separator();
    }
    let any = shown.on().next().is_some();
    menu.item(
        &MenuItemBuilder::with_id("off", "All Off")
            .enabled(any)
            .build(app)?,
    )
    .item(&MenuItemBuilder::with_id("open", "Open tunnelrow").build(app)?)
    .item(&MenuItemBuilder::with_id("quit", "Quit").build(app)?)
    .build()
}

pub(crate) fn choose(app: &AppHandle, item: &str) {
    let request = match item {
        "open" => return crate::report(crate::show(app)),
        "quit" => return app.exit(0),
        "release" => {
            let app = app.clone();
            std::thread::spawn(move || {
                // The window says what is wrong, also when this did not work.
                if crate::calls::open_internet().is_err() {
                    let window = app.clone();
                    let _ = app.run_on_main_thread(move || crate::report(crate::show(&window)));
                }
            });
            return;
        }
        "off" => Request::AllOff {},
        item => {
            let Some(name): Option<Name> =
                item.strip_prefix(VPN).and_then(|name| name.parse().ok())
            else {
                return;
            };
            let names = vec![name];
            let now = Shown::now();
            let item = now.on().find(|item| item.name == names[0].as_str());
            if item.is_some_and(|item| item.condition == Condition::Asks) {
                // The window is where the question can be answered.
                return crate::report(crate::show(app));
            }
            if item.is_some() {
                Request::Off { names }
            } else {
                Request::On { names }
            }
        }
    };
    let app = app.clone();
    std::thread::spawn(move || {
        // The window says why. Without it a click that did nothing would stay unexplained.
        if service::order(&request).is_err() {
            let window = app.clone();
            let _ = app.run_on_main_thread(move || crate::report(crate::show(&window)));
        }
    });
}

fn draw(app: &AppHandle, tray: &TrayIcon, shown: &Shown) -> tauri::Result<()> {
    tray.set_menu(Some(menu(app, shown)?))?;
    tray.set_icon_templated(Some(picture(shown.look())?))
}

pub(crate) fn start(app: &AppHandle) -> tauri::Result<()> {
    let nothing = Shown {
        items: Vec::new(),
        runs: false,
        held: Held::No,
    };
    let tray = TrayIconBuilder::with_id("tunnelrow")
        .icon_templated(picture(Look::Off)?)
        .tooltip("tunnelrow")
        .menu(&menu(app, &nothing)?)
        .build(app)?;
    let app = app.clone();
    std::thread::spawn(move || {
        let mut before = nothing;
        loop {
            let now = Shown::now();
            if now != before {
                let shown = now.clone();
                let (handle, tray) = (app.clone(), tray.clone());
                let _ = app.run_on_main_thread(move || crate::report(draw(&handle, &tray, &shown)));
                before = now;
            }
            std::thread::sleep(LOOK);
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(items: &[(&str, &str, Condition)]) -> Shown {
        let item = |(name, group, condition): &(&str, &str, Condition)| Item {
            name: (*name).to_owned(),
            group: (*group).to_owned(),
            condition: *condition,
        };
        Shown {
            items: items.iter().map(item).collect(),
            runs: true,
            held: Held::No,
        }
    }

    #[test]
    fn says_what_is_on_and_what_does_not_work() {
        let all = [
            ("a", "Finch", Condition::On),
            ("b", "Chains", Condition::Lost),
            ("c", "Birch", Condition::Off),
        ];
        let now = shown(&all);
        assert_eq!(now.summary(), "1 on, 1 not connected");
        assert_eq!(now.groups(), ["Chains", "Birch", "Finch"]);
        assert_eq!(
            now.on().map(|item| item.name.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(now.look() == Look::Lost);
        assert_eq!(shown(&all[2..]).summary(), "All off");
        let dead = Shown {
            held: Held::Dead,
            runs: false,
            items: Vec::new(),
        };
        assert_eq!(dead.summary(), "tunnelrow holds the internet closed");
        assert!(dead.look() == Look::Lost);
        assert!(shown(&all[..1]).look() == Look::On && shown(&all[2..]).look() == Look::Off);
    }
}
