//! The command line, and the start of the service.

mod answer;
#[cfg(unix)]
mod backlog;
#[cfg(unix)]
mod install;
mod options;
mod print;
#[cfg(unix)]
mod service;
#[cfg(unix)]
mod store;
#[cfg(unix)]
mod threads;

use anyhow::{Context, bail, ensure};
use clap::{CommandFactory, Parser};
use options::{AddKind, ChainOrder, Command, GuardChoice, Options, RuleOrder, ServiceOrder};
use print::Printer;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tunnelrow_client::bring::{Wish, bring};
use tunnelrow_client::{files, service as client};
use tunnelrow_core::control::{Condition, Line, Reply, Request};
use tunnelrow_core::l2tp::L2tp;
use tunnelrow_core::profile::{Endpoint, Kind, Offer, Profile, Secrets};
use tunnelrow_core::settings::{Chain, Guard, Otherwise, Rule, Target, What};
use tunnelrow_core::text::{Name, shown};

const NOT_CONNECTED: u8 = 3;

fn main() -> ExitCode {
    let options = Options::parse();
    let mut printer = Printer::new(options.json);
    match act(options.command, &mut printer).and_then(|code| printer.finish().map(|()| code)) {
        Ok(code) => code,
        Err(error) => {
            print::complain(&format!("{error:#}"));
            ExitCode::FAILURE
        }
    }
}

fn target(text: &str) -> anyhow::Result<Target> {
    Ok(match text {
        "direct" => Target::Direct,
        "block" => Target::Block,
        name => Target::Through(named(name)?),
    })
}

fn named(text: &str) -> anyhow::Result<Name> {
    text.parse()
        .with_context(|| format!("\"{}\" cannot be a name", shown(text)))
}

fn guard(choice: GuardChoice) -> Guard {
    match choice {
        GuardChoice::WhileOn => Guard::WhileOn,
        GuardChoice::Always => Guard::Always,
        GuardChoice::Never => Guard::Never,
    }
}

fn act(command: Command, printer: &mut Printer) -> anyhow::Result<ExitCode> {
    match command {
        Command::Import {
            files,
            name,
            group,
            replace,
        } => {
            let wish = Wish {
                name: name.as_ref(),
                group: group.as_ref(),
                replace,
            };
            return bring_in(&files, &wish, printer);
        }
        Command::Add { kind } => add(kind)?,
        Command::Remove { name } => client::order(&Request::Remove { name })?,
        Command::On { names, no_wait } => {
            client::order(&Request::On {
                names: names.clone(),
            })?;
            if !no_wait {
                return wait_for(&names, printer);
            }
        }
        Command::Answer { name, keep } => {
            let asked = client::status()?
                .lines
                .into_iter()
                .find_map(|line| line.asked.filter(|asked| asked.name == name));
            let asked = asked.with_context(|| format!("{name} asks nothing"))?;
            answer::answer(asked, keep)?;
            return wait_for(&[name], printer);
        }
        Command::Off { all: true, .. } => client::order(&Request::AllOff {})?,
        Command::Off { names, .. } => client::order(&Request::Off { names })?,
        Command::Status => printer.status(&client::status()?)?,
        Command::Which { address } => match client::ask(&Request::Which { address })? {
            Reply::Which(answer) => printer.which(&answer)?,
            Reply::Refused { reason } => bail!("{reason}"),
            _ => bail!("the service gave an answer to something else"),
        },
        Command::Exit { name } => match client::ask(&Request::Exit { name })? {
            Reply::Exit { address } => printer.exit(address)?,
            Reply::Refused { reason } => bail!("{reason}"),
            _ => bail!("the service gave an answer to something else"),
        },
        Command::Rule { order } => rule(order, printer)?,
        Command::Rest { to, guard: choice } => client::change(|settings| {
            let target = if to == "own" {
                None
            } else {
                Some(target(&to)?)
            };
            settings.otherwise = Otherwise {
                target,
                guard: choice.map(guard),
            };
            Ok(())
        })?,
        Command::Guard { name, choice } => {
            let status = client::status()?;
            ensure!(
                status.lines.iter().any(|line| line.name == name),
                "there is no VPN or chain called {name}"
            );
            client::change(|settings| {
                settings.guards.insert(name, guard(choice));
                Ok(())
            })?;
        }
        Command::Chain { order } => chain(order, printer)?,
        Command::Service { order } => service(order)?,
        Command::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Options::command(),
                "tunnelrow",
                &mut std::io::stdout(),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn add(kind: AddKind) -> anyhow::Result<()> {
    let AddKind::L2tp {
        name,
        server,
        user,
        networks,
        domains,
        local_name,
        old_ciphers,
        plain_password,
        group,
        replace,
    } = kind;
    let server = match server.parse::<IpAddr>() {
        Ok(address) => SocketAddr::new(address, 500).to_string(),
        Err(_) => format!("{server}:500"),
    };
    let server = Endpoint::try_from(server)
        .map_err(|_| anyhow::anyhow!("the server is a name or an address, without a port"))?;
    let kind = Kind::L2tp(L2tp {
        server,
        user,
        local_name,
        old_ciphers,
        plain_password,
    });
    let offer = Offer {
        networks,
        domains,
        ..Offer::default()
    };
    let profile = Profile::new(name, group, offer, kind)?;
    client::order(&Request::Add {
        profile: Box::new(profile),
        secrets: Secrets::Texts(BTreeMap::new()),
        replace,
    })
}

fn rule(order: RuleOrder, printer: &mut Printer) -> anyhow::Result<()> {
    match order {
        RuleOrder::List => printer.settings(&client::settings()?.0),
        RuleOrder::Add {
            networks,
            to,
            at,
            guard: choice,
        } => client::change(|settings| {
            let last = settings.rules.len() + 1;
            let at = at.unwrap_or(last);
            ensure!(
                (1..=last).contains(&at),
                "a new rule can have place 1 to {last}"
            );
            settings.rules.insert(
                at - 1,
                Rule {
                    what: What::Networks(networks),
                    to: target(&to)?,
                    guard: choice.map(guard),
                },
            );
            Ok(())
        }),
        RuleOrder::Remove { place } => client::change(|settings| {
            ensure!(
                (1..=settings.rules.len()).contains(&place),
                "there is no rule {place}"
            );
            settings.rules.remove(place - 1);
            Ok(())
        }),
        RuleOrder::Move { from, to } => client::change(|settings| {
            let places = 1..=settings.rules.len();
            ensure!(
                places.contains(&from) && places.contains(&to),
                "there are {} rules",
                settings.rules.len()
            );
            let rule = settings.rules.remove(from - 1);
            settings.rules.insert(to - 1, rule);
            Ok(())
        }),
    }
}

fn chain(order: ChainOrder, printer: &mut Printer) -> anyhow::Result<()> {
    match order {
        ChainOrder::List => printer.settings(&client::settings()?.0),
        ChainOrder::Add { name, hops } => client::change(|settings| {
            settings.chains.push(Chain { name, hops });
            Ok(())
        }),
        ChainOrder::Remove { name } => client::change(|settings| {
            let before = settings.chains.len();
            settings.chains.retain(|chain| chain.name != name);
            ensure!(
                settings.chains.len() < before,
                "there is no chain called {name}"
            );
            Ok(())
        }),
    }
}

/// Reads files and hands what is in them to the service.
fn bring_in(paths: &[String], wish: &Wish<'_>, printer: &mut Printer) -> anyhow::Result<ExitCode> {
    let mut failed = false;
    for path in paths {
        let files = files::read(path)?;
        ensure!(
            wish.name.is_none() || paths.len() == 1 && files.found.len() == 1,
            "--name is for one file"
        );
        ensure!(
            wish.name.is_some() || path != "-",
            "standard input has no name. Give one with --name"
        );
        for other in &files.others {
            print::complain(&format!("{}: not a file of a VPN, left out", shown(other)));
        }
        if files.found.is_empty() {
            print::complain(&format!("{}: no file of a VPN in it", shown(path)));
            failed = true;
        }
        for outcome in bring(&files, wish) {
            failed |= outcome.problem.is_some();
            printer.imported(outcome)?;
        }
    }
    printer.imports()?;
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Waits until the VPNs answer, and says of each how it went.
fn wait_for(names: &[Name], printer: &mut Printer) -> anyhow::Result<ExitCode> {
    const PATIENCE: Duration = Duration::from_secs(20);
    let mut started = Instant::now();
    loop {
        let status = client::status()?;
        let lines: Vec<_> = status
            .lines
            .iter()
            .filter(|line| names.contains(&line.name))
            .cloned()
            .collect();
        let asked = lines.iter().find_map(|line| line.asked.clone());
        if let Some(asked) = asked.filter(|_| std::io::stdin().is_terminal()) {
            answer::answer(asked, false)?;
            started = Instant::now();
            continue;
        }
        let waits = |line: &Line| matches!(line.condition, Condition::Asks | Condition::Ended);
        let on = lines.iter().all(|line| line.condition == Condition::On);
        if on || lines.iter().any(waits) || started.elapsed() > PATIENCE {
            printer.switched(&status, &lines)?;
            return Ok(if on {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(NOT_CONNECTED)
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(unix)]
fn service(order: ServiceOrder) -> anyhow::Result<()> {
    match order {
        ServiceOrder::Install { owner } => install::install(install::owner(owner)?),
        ServiceOrder::Uninstall { forget } => install::uninstall(forget),
        ServiceOrder::Repair => install::repair(),
        ServiceOrder::Speak { user } => service::speak(user),
        ServiceOrder::End { user } => Ok(tunnelrow_system::cage::end_all(user)?),
        ServiceOrder::Open => install::open(),
        ServiceOrder::Run { owner } => {
            ensure!(nix::unistd::geteuid().is_root(), "the service runs as root");
            service::run(owner)
        }
    }
}

#[cfg(not(unix))]
fn service(_: ServiceOrder) -> anyhow::Result<()> {
    bail!("tunnelrow does not run on this system yet")
}
