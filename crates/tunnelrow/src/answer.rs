//! Asking the user what a VPN wants to know.

use crate::print::ask;
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal};
use tunnelrow_client::service as client;
use tunnelrow_core::control::{Asked, Request};
use tunnelrow_core::kind::{Answer, Purpose, Question};
use tunnelrow_core::profile::SecretText;
use tunnelrow_core::text::{Name, shown};
use zeroize::Zeroizing;

const LONGEST: u64 = 4096;

fn line() -> anyhow::Result<Zeroizing<String>> {
    use io::Read;
    let mut text = Zeroizing::new(String::new());
    let length = io::stdin().lock().take(LONGEST).read_line(&mut text)?;
    anyhow::ensure!(length > 0, "no answer was given");
    let end = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(end);
    Ok(text)
}

/// Reads a line that the terminal does not show.
#[cfg(unix)]
fn hidden() -> anyhow::Result<Zeroizing<String>> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let input = io::stdin();
    if !input.is_terminal() {
        return line();
    }
    let before = tcgetattr(&input)?;
    let mut quiet = before.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(&input, SetArg::TCSAFLUSH, &quiet)?;
    let read = line();
    tcsetattr(&input, SetArg::TCSAFLUSH, &before)?;
    ask("\n")?;
    read
}

#[cfg(not(unix))]
fn hidden() -> anyhow::Result<Zeroizing<String>> {
    line()
}

fn yes(question: &str) -> anyhow::Result<bool> {
    ask(&format!("{question} [y/N] "))?;
    Ok(matches!(line()?.trim(), "y" | "Y" | "yes"))
}

fn text(prompt: &str, shown: bool) -> anyhow::Result<Option<SecretText>> {
    ask(prompt)?;
    let mut text = if shown { line() } else { hidden() }?;
    Ok((!text.is_empty()).then(|| SecretText::new(std::mem::take(&mut *text))))
}

/// The beginning of a list, and how many there are.
fn listed(all: &[impl ToString], in_all: usize) -> String {
    let texts: Vec<String> = all.iter().take(8).map(ToString::to_string).collect();
    let more = if in_all > texts.len() {
        format!(" and {} more, {in_all} in all", in_all - texts.len())
    } else {
        String::new()
    };
    texts.join(", ") + &more
}

/// What a server wants to change, line by line.
fn change(name: &Name, question: &Question) -> String {
    let Question::Change {
        domains,
        wants,
        wants_in_all,
        networks,
        in_all,
        gone,
        names,
    } = question
    else {
        return String::new();
    };
    let mut text = format!("{name}: its server wants a change.\n");
    if !domains.is_empty() {
        let _ = writeln!(
            text,
            "  To look up all names under: {}",
            listed(domains, domains.len())
        );
    }
    if !wants.is_empty() {
        let _ = writeln!(
            text,
            "  To carry these, which another VPN carries now: {}",
            listed(wants, *wants_in_all)
        );
    }
    if !networks.is_empty() {
        let _ = writeln!(
            text,
            "  To carry these no longer, so that they go directly: {}",
            listed(networks, *in_all)
        );
    }
    if !gone.is_empty() {
        let _ = writeln!(
            text,
            "  To look up names under these elsewhere: {}",
            listed(gone, gone.len())
        );
    }
    if *names {
        text.push_str("  To look up no names any more, so that everybody on the way sees them.\n");
    }
    text
}

/// Puts a question to the user and gives the answer to the service. An empty line cancels.
pub(crate) fn answer(asked: Asked, keep: bool) -> anyhow::Result<()> {
    let name = &asked.name;
    let answer = match &asked.question {
        Question::Text {
            purpose,
            user,
            reason,
        } => {
            if let Some(reason) = reason {
                ask(&format!("{name}: {}\n", shown(reason)))?;
            }
            let what = match purpose {
                Purpose::User => "user name",
                Purpose::Password => "password",
                Purpose::SharedSecret => "shared secret",
                Purpose::Passphrase => "passphrase of the key",
                Purpose::PrivateKey | Purpose::TunnelKey => "key",
            };
            let user = user
                .as_ref()
                .map_or_else(String::new, |user| format!(" for {}", shown(user)));
            let prompt = format!("{name}: {what}{user}: ");
            match text(&prompt, *purpose == Purpose::User)? {
                Some(text) => Answer::Text {
                    text,
                    keep: keep || io::stdin().is_terminal() && yes("Keep it for the next time?")?,
                },
                None => Answer::Cancel {},
            }
        }
        Question::Code { text: told, reason } => {
            if let Some(reason) = reason {
                ask(&format!("{name}: {}\n", shown(reason)))?;
            }
            match text(&format!("{name}: {} ", shown(told)), false)? {
                Some(text) => Answer::Text { text, keep: false },
                None => Answer::Cancel {},
            }
        }
        Question::Certificate {
            fingerprint,
            subject,
            issuer,
            problem,
        } => {
            ask(&format!(
                "{name}: nobody vouches for this server: {}\n  it says it is {}\n  signed by {}\n  SHA-256 {fingerprint}\n",
                shown(problem),
                shown(subject),
                shown(issuer)
            ))?;
            if yes("Is this the right fingerprint?")? {
                Answer::Trust {}
            } else {
                Answer::Cancel {}
            }
        }
        Question::Change { .. } => {
            ask(&change(name, &asked.question))?;
            if yes("Is that all right?")? {
                Answer::Agree {}
            } else {
                Answer::Cancel {}
            }
        }
        Question::Browser { address } => {
            ask(&format!("{name}: sign in at {}\n", shown(address)))?;
            if yes("Is that done?")? {
                Answer::Opened {}
            } else {
                Answer::Cancel {}
            }
        }
    };
    client::order(&Request::Answer {
        name: asked.name,
        number: asked.number,
        answer,
    })
}
