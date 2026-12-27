//! Running the tools of the system. Always by their full path and with a list of arguments, never through a shell.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(20);
const MOST_OUTPUT: u64 = 8 << 20;

#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    #[error("{0} could not be started: {1}")]
    Start(String, std::io::Error),
    #[error("{0} did not finish in time")]
    Slow(String),
    #[error("{0} failed: {1}")]
    Failed(String, String),
}

/// The full path of a tool. The search path of whoever started us does not count.
pub fn find(tool: &str) -> Option<String> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|directory| format!("{directory}/{tool}"))
        .find(|path| std::fs::metadata(path).is_ok_and(|found| found.is_file()))
}

/// Runs a tool and gives what it wrote. `input` is written to its standard input.
pub fn run(tool: &str, arguments: &[&str], input: Option<&str>) -> Result<String, CommandError> {
    let told = || format!("{tool} {}", arguments.first().unwrap_or(&""));
    let missing = || CommandError::Start(told(), std::io::ErrorKind::NotFound.into());
    let path = find(tool).ok_or_else(missing)?;
    let mut child = Command::new(path)
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| CommandError::Start(told(), error))?;
    let reader = |stream: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(stream) = stream {
                let _ = stream.take(MOST_OUTPUT).read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        })
    };
    let output = reader(
        child
            .stdout
            .take()
            .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
    );
    let errors = reader(
        child
            .stderr
            .take()
            .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
    );
    if let (Some(input), Some(mut stream)) = (input, child.stdin.take()) {
        // A tool that stops early says so itself in its exit code.
        let _ = stream.write_all(input.as_bytes());
    }
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < PATIENCE => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CommandError::Slow(told()));
            }
            Err(error) => return Err(CommandError::Start(told(), error)),
        }
    };
    let (output, errors) = (
        output.join().unwrap_or_default(),
        errors.join().unwrap_or_default(),
    );
    if status.success() {
        Ok(output)
    } else {
        let line = errors
            .lines()
            .chain(output.lines())
            .find(|line| !line.trim().is_empty())
            .unwrap_or("no message");
        Err(CommandError::Failed(
            told(),
            tunnelrow_core::text::shown(line.trim()),
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn gives_output_and_errors() {
        assert_eq!(run("cat", &[], Some("hello")).unwrap(), "hello");
        assert!(matches!(
            run("ls", &["/no/such/place"], None),
            Err(CommandError::Failed(..))
        ));
        assert!(matches!(
            run("no-such-tool", &[], None),
            Err(CommandError::Start(..))
        ));
    }
}
