//! Everything that is written goes through here.

use std::fmt::Write as _;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use tunnelrow_client::bring::Outcome;
use tunnelrow_core::control::{Answer, Condition, Line, Status, Warning};
use tunnelrow_core::plan::{Reason, Way};
use tunnelrow_core::settings::{Guard, Settings, Target, What};
use tunnelrow_core::text::shown;

pub(crate) struct Printer {
    json: bool,
    imported: Vec<Outcome>,
}

/// Writes a line to standard error.
pub(crate) fn complain(text: &str) {
    let _ = writeln!(io::stderr().lock(), "tunnelrow: {text}");
}

/// Writes a question. It goes to standard error, so that the output stays what a program can read.
pub(crate) fn ask(text: &str) -> anyhow::Result<()> {
    let mut out = io::stderr().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn write(text: &str) -> anyhow::Result<()> {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.into()),
        _ => Ok(()),
    }
}

fn document(value: &impl serde::Serialize) -> anyhow::Result<()> {
    write(&format!("{}\n", serde_json::to_string_pretty(value)?))
}

fn condition(condition: Condition) -> &'static str {
    match condition {
        Condition::Off => "off",
        Condition::Waiting => "no network",
        Condition::LookingUp => "looking up",
        Condition::Connecting => "connecting",
        Condition::On => "on",
        Condition::Lost => "no answer",
        Condition::Asks => "asks you",
        Condition::Ended => "ended",
    }
}

fn amount(bytes: u64) -> String {
    let units = ["B", "kB", "MB", "GB", "TB"];
    let mut at = 0;
    let mut tenths = u128::from(bytes) * 10;
    while tenths >= 10_000 && at + 1 < units.len() {
        tenths /= 1000;
        at += 1;
    }
    if at == 0 {
        format!("{bytes} B")
    } else {
        format!("{}.{} {}", tenths / 10, tenths % 10, units[at])
    }
}

fn way(way: &Way) -> String {
    match way {
        Way::Through(name) => format!("through {name}"),
        Way::Direct => "directly".to_owned(),
        Way::Block => "nowhere, it is blocked".to_owned(),
    }
}

fn target(target: &Target) -> &str {
    match target {
        Target::Through(name) => name.as_str(),
        Target::Direct => "direct",
        Target::Block => "block",
    }
}

fn guard(guard: Option<Guard>) -> &'static str {
    match guard {
        None => "",
        Some(Guard::WhileOn) => "  (stopped when it drops)",
        Some(Guard::Always) => "  (stopped when it drops or is off)",
        Some(Guard::Never) => "  (directly when it drops)",
    }
}

pub(crate) fn words(warning: &Warning) -> String {
    let words = match warning {
        Warning::Other(text) => return shown(text),
        Warning::Weak => "weak: it uses ciphers that can be broken",
        Warning::Unproven => {
            "its server did not prove that it knows the password, so whoever has the shared secret can pretend to be it"
        }
        Warning::Beside => {
            "another program on this machine uses IPsec too, such as the VPN of the system. Many servers allow one connection for each user: if it goes to the same server, one of the two can be ended or refused"
        }
        Warning::SamePort => {
            "another program on this machine uses IPsec too, such as the VPN of the system, and the server of this VPN only takes the port that both of them use. If it goes to the same server, one of the two stops. Stop that program, and this VPN comes back by itself"
        }
    };
    words.to_owned()
}

fn row(text: &mut String, line: &Line, width: usize) {
    let detail = if line.hops.is_empty() {
        line.servers.join(", ")
    } else {
        line.hops
            .iter()
            .map(|hop| hop.name.to_string())
            .collect::<Vec<_>>()
            .join(" > ")
    };
    let _ = write!(
        text,
        "{:width$}  {:10}  {detail}",
        line.name,
        condition(line.condition)
    );
    if line.condition != Condition::Off {
        let _ = write!(
            text,
            "  in {}, out {}",
            amount(line.received),
            amount(line.sent)
        );
    }
    if line.open {
        let _ = write!(
            text,
            "\n{:width$}  goes directly until it is known what this one carries",
            ""
        );
    }
    if let Some(name) = &line.proved {
        let _ = write!(
            text,
            "\n{:width$}  its server calls itself {}",
            "",
            shown(name)
        );
    }
    for warning in &line.warnings {
        let words = words(warning);
        let _ = write!(text, "\n{:width$}  {words}", "");
    }
    if let Some(asked) = &line.asked {
        let _ = write!(
            text,
            "\n{:width$}  answer with: tunnelrow answer {}",
            "", asked.name
        );
    }
    if let Some(problem) = &line.problem {
        let _ = write!(text, "\n{:width$}  {}", "", shown(problem));
    }
    text.push('\n');
}

impl Printer {
    pub(crate) fn new(json: bool) -> Self {
        Self {
            json,
            imported: Vec::new(),
        }
    }

    #[expect(clippy::unused_self, reason = "the counterpart of new")]
    pub(crate) fn finish(&self) -> anyhow::Result<()> {
        match io::stdout().flush() {
            Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.into()),
            _ => Ok(()),
        }
    }

    pub(crate) fn status(&self, status: &Status) -> anyhow::Result<()> {
        if self.json {
            return document(status);
        }
        let mut text = String::new();
        let width = status
            .lines
            .iter()
            .map(|line| line.name.as_str().chars().count())
            .max()
            .unwrap_or(0);
        let mut group = None;
        for line in &status.lines {
            if line.group != group {
                if let Some(name) = &line.group {
                    let _ = writeln!(text, "\n{name}");
                }
                group.clone_from(&line.group);
            }
            row(&mut text, line, width);
        }
        if status.lines.is_empty() {
            text.push_str("No VPN yet. Add one with: tunnelrow import <file>\n");
        }
        write(text.trim_start_matches('\n'))?;
        Self::warn(status);
        Ok(())
    }

    fn warn(status: &Status) {
        if let Some(problem) = &status.problem {
            complain(&format!(
                "the network could not be arranged: {}",
                shown(problem)
            ));
        }
        if status.dns_outside {
            complain(
                "questions for the DNS go directly: the VPN for everything names no DNS server",
            );
        }
        if status.disturbed {
            complain("another program took the guard away in the meantime. It was put back");
        }
        for line in &status.lines {
            for warning in [Warning::Beside, Warning::SamePort] {
                if line.warnings.contains(&warning) {
                    complain(&format!("{}: {}", line.name, words(&warning)));
                }
            }
        }
        for line in status.lines.iter().filter(|line| line.unasked) {
            complain(&format!(
                "{}: its DNS servers are not asked, because it does not carry everything and names no domain",
                line.name
            ));
        }
        if status.network.is_none() {
            complain("this machine has no network");
        }
    }

    pub(crate) fn switched(&self, status: &Status, lines: &[Line]) -> anyhow::Result<()> {
        if self.json {
            return document(&lines);
        }
        for line in lines.iter().filter(|line| line.condition != Condition::On) {
            let reason = line
                .problem
                .as_deref()
                .map_or_else(|| condition(line.condition).to_owned(), shown);
            let traffic = if line.open {
                "Traffic goes directly until it is known what it carries"
            } else {
                "Its traffic is stopped until it is, or until: tunnelrow off"
            };
            complain(&format!(
                "{} is not connected: {reason}. {traffic}",
                line.name
            ));
        }
        Self::warn(status);
        Ok(())
    }

    pub(crate) fn which(&self, answer: &Answer) -> anyhow::Result<()> {
        if self.json {
            return document(answer);
        }
        let reason = match &answer.reason {
            Reason::Rule(place) => format!("rule {place}"),
            Reason::Own(name) => format!("{name} carries {}", answer.network),
            Reason::Server(name) => format!("the server of {name}"),
            Reason::Local => format!("{} is a network of this machine", answer.network),
            Reason::Router => "it is the router of this network, which stays out of every VPN because this system checks senders strictly (rp_filter)".to_owned(),
            Reason::Otherwise => "no rule".to_owned(),
        };
        write(&format!(
            "{} goes {}: {reason}\n",
            answer.address,
            way(&answer.way)
        ))
    }

    pub(crate) fn exit(&self, address: IpAddr) -> anyhow::Result<()> {
        if self.json {
            return document(&serde_json::json!({ "address": address }));
        }
        write(&format!("{address}\n"))
    }

    pub(crate) fn settings(&self, settings: &Settings) -> anyhow::Result<()> {
        if self.json {
            return document(settings);
        }
        let mut text = String::new();
        for (at, rule) in settings.rules.iter().enumerate() {
            let What::Networks(networks) = &rule.what;
            let networks: Vec<String> = networks.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                text,
                "{:3}  {}  ->  {}{}",
                at + 1,
                networks.join(", "),
                target(&rule.to),
                guard(rule.guard)
            );
        }
        let rest = settings.otherwise.target.as_ref().map_or("own", target);
        let _ = writeln!(text, "rest  ->  {rest}{}", guard(settings.otherwise.guard));
        for (name, kept) in &settings.guards {
            let _ = writeln!(text, "{name}{}", guard(Some(*kept)));
        }
        for chain in &settings.chains {
            let hops: Vec<String> = chain.hops.iter().map(ToString::to_string).collect();
            let _ = writeln!(text, "chain {}  =  {}", chain.name, hops.join(" > "));
        }
        write(&text)
    }

    pub(crate) fn imported(&mut self, outcome: Outcome) -> anyhow::Result<()> {
        if let Some(problem) = &outcome.problem {
            complain(&format!("{}: {problem}", outcome.file));
        }
        if let (false, Some(profile)) = (self.json, &outcome.added) {
            let networks = &profile.offer.networks;
            let named: Vec<String> = networks.iter().take(4).map(ToString::to_string).collect();
            let more = networks.len().saturating_sub(named.len());
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            let what = if networks.is_empty() {
                "it says what it carries once connected".to_owned()
            } else {
                format!("carries {}{more}", named.join(", "))
            };
            write(&format!("{}: {what}\n", profile.name))?;
            for left in &outcome.left_out {
                if left.warning {
                    complain(&format!("{}: {}: {}", profile.name, left.key, left.value));
                    continue;
                }
                let what = if left.script {
                    "a script, never run"
                } else if left.unknown {
                    "it has no effect here"
                } else {
                    "arranged by tunnelrow itself"
                };
                complain(&format!(
                    "{}: line {} left out, {what}: {} = {}",
                    profile.name, left.line, left.key, left.value
                ));
            }
            if profile.kind.knows_offer() && profile.offer.dns.is_empty() {
                complain(&format!("{}: names no DNS server", profile.name));
            }
        }
        self.imported.push(outcome);
        Ok(())
    }

    pub(crate) fn imports(&self) -> anyhow::Result<()> {
        let count = self
            .imported
            .iter()
            .filter(|outcome| outcome.added.is_some())
            .count();
        match (self.json, count) {
            (true, _) => document(&self.imported),
            (false, 0 | 1) => Ok(()),
            (false, count) => write(&format!("{count} VPNs added\n")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_short() {
        for (bytes, text) in [
            (0, "0 B"),
            (999, "999 B"),
            (1000, "1.0 kB"),
            (1_234_567, "1.2 MB"),
            (u64::MAX, "18446744.0 TB"),
        ] {
            assert_eq!(amount(bytes), text);
        }
    }
}
