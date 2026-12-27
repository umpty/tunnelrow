//! One program for each user. A second start shows the window of the first one. macOS does that by itself.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(2);

/// A place that only this user can reach. `None` on a system that offers none, where nothing is shared.
fn place() -> Option<PathBuf> {
    let directory = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    directory
        .is_absolute()
        .then(|| directory.join("io.github.umpty.tunnelrow"))
}

pub(crate) enum Start {
    /// This is the first one. It is told when somebody starts another.
    First(Option<UnixListener>),
    /// The first one has shown its window.
    Second,
}

pub(crate) fn start() -> io::Result<Start> {
    let Some(place) = place() else {
        return Ok(Start::First(None));
    };
    if let Ok(mut other) = UnixStream::connect(&place) {
        other.set_read_timeout(Some(PATIENCE))?;
        other.write_all(b"show")?;
        // An answer means that it lives. Without one it hangs, and somebody wants a window.
        if other.read(&mut [0; 1]).is_ok_and(|length| length == 1) {
            return Ok(Start::Second);
        }
    }
    match std::fs::remove_file(&place) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => UnixListener::bind(&place).map(Some).map(Start::First),
    }
}

/// Calls `show` for each further start.
pub(crate) fn listen(listener: UnixListener, show: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut word = [0; 4];
            let asked = stream
                .set_read_timeout(Some(PATIENCE))
                .and_then(|()| stream.read_exact(&mut word));
            if asked.is_ok() && &word == b"show" {
                show();
                // Whoever asked may be gone.
                let _ = stream.write_all(b"1");
            }
        }
    });
}
