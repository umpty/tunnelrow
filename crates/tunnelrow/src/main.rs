//! The command line, and the start of the service.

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

use anyhow::{bail, ensure};
use clap::{CommandFactory, Parser};
use options::{Command, Options, ServiceOrder};
use print::Printer;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tunnelrow_client::bring::{Wish, bring};
use tunnelrow_client::{files, service as client};
use tunnelrow_core::control::{Condition, Reply, Request};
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
        Command::Remove { name } => client::order(&Request::Remove { name })?,
        Command::On { names, no_wait } => {
            client::order(&Request::On {
                names: names.clone(),
            })?;
            if !no_wait {
                return wait_for(&names, printer);
            }
        }
        Command::Off { all: true, .. } => client::order(&Request::AllOff {})?,
        Command::Off { names, .. } => client::order(&Request::Off { names })?,
        Command::Status => printer.status(&client::status()?)?,
        Command::Exit { name } => match client::ask(&Request::Exit { name })? {
            Reply::Exit { address } => printer.exit(address)?,
            Reply::Refused { reason } => bail!("{reason}"),
            _ => bail!("the service gave an answer to something else"),
        },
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
            print::complain(&format!("{}: not a .conf file, left out", shown(other)));
        }
        if files.found.is_empty() {
            print::complain(&format!("{}: no .conf file in it", shown(path)));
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
    const PATIENCE: Duration = Duration::from_secs(12);
    let started = Instant::now();
    loop {
        let status = client::status()?;
        let lines: Vec<_> = status
            .lines
            .iter()
            .filter(|line| names.contains(&line.name))
            .cloned()
            .collect();
        let on = lines.iter().all(|line| line.condition == Condition::On);
        if on || started.elapsed() > PATIENCE {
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
