//! Asking the service.

use crate::places;
use anyhow::{Context, bail};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::time::Duration;
use tunnelrow_core::control::{LONGEST_LINE, Reply, Request, Status};
use tunnelrow_core::settings::Settings;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error(
    "the service of tunnelrow does not run. Install it with: sudo tunnelrow service install. If this machine has no internet, traffic may still be stopped. Give the network back with: sudo tunnelrow service repair"
)]
struct NotThere;

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
#[error(
    "the service of tunnelrow does not run and holds the internet closed. Start it with: sudo tunnelrow service install, or give the network back with: sudo tunnelrow service repair"
)]
struct Held;

/// True when the firewall holds something back, whether the service answers or not.
pub fn holds() -> bool {
    places::held().exists()
}

/// True when there is no service at all, which is not the same as one that fails.
pub fn missing(error: &anyhow::Error) -> bool {
    error.is::<NotThere>()
}

#[cfg(unix)]
const PATIENCE: Duration = Duration::from_secs(60);
/// What a window asks all the time takes no time in the service.
#[cfg(unix)]
const LOOK: Duration = Duration::from_secs(5);

#[cfg(unix)]
fn connect(patience: Duration) -> anyhow::Result<std::os::unix::net::UnixStream> {
    use std::io::ErrorKind;
    let stream = match std::os::unix::net::UnixStream::connect(places::socket()) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(if holds() {
                Held.into()
            } else {
                NotThere.into()
            });
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            bail!("the service of tunnelrow belongs to another user of this machine")
        }
        Err(error) => return Err(error).context("the service of tunnelrow cannot be reached"),
    };
    stream.set_read_timeout(Some(patience))?;
    stream.set_write_timeout(Some(patience))?;
    Ok(stream)
}

#[cfg(not(unix))]
fn connect() -> anyhow::Result<std::net::TcpStream> {
    bail!("tunnelrow does not run on this system yet")
}

pub fn ask(request: &Request) -> anyhow::Result<Reply> {
    #[cfg(unix)]
    let mut stream = connect(if matches!(request, Request::Status {}) {
        LOOK
    } else {
        PATIENCE
    })?;
    #[cfg(not(unix))]
    let mut stream = connect()?;
    let mut line = Zeroizing::new(serde_json::to_vec(request)?);
    line.push(b'\n');
    // One that refuses at once does not read the question, and still says why.
    let sent = stream.write_all(&line);
    let mut answer = Vec::new();
    let heard = BufReader::new(stream)
        .take(LONGEST_LINE)
        .read_until(b'\n', &mut answer);
    if answer.is_empty() {
        sent.and(heard)
            .context("the service of tunnelrow does not answer")?;
        bail!(
            "the service of tunnelrow did not answer. It serves the user who installed it, and root"
        );
    }
    serde_json::from_slice(&answer).context(
        "the service of tunnelrow is of another version. Install it again with: sudo tunnelrow service install",
    )
}

fn odd<T>(reply: &Reply) -> anyhow::Result<T> {
    match reply {
        Reply::Refused { reason } => bail!("{reason}"),
        _ => bail!("the service gave an answer to something else"),
    }
}

pub fn order(request: &Request) -> anyhow::Result<()> {
    match ask(request)? {
        Reply::Done {} => Ok(()),
        other => odd(&other),
    }
}

pub fn status() -> anyhow::Result<Status> {
    match ask(&Request::Status {})? {
        Reply::Status(status) => Ok(*status),
        other => odd(&other),
    }
}

pub fn settings() -> anyhow::Result<(Settings, u64)> {
    match ask(&Request::Settings {})? {
        Reply::Settings { settings, version } => Ok((settings, version)),
        other => odd(&other),
    }
}

/// Changes the settings from what they are now.
pub fn change(change: impl FnOnce(&mut Settings) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let (mut settings, version) = settings()?;
    change(&mut settings)?;
    order(&Request::Arrange { settings, version })
}
