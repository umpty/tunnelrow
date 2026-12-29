//! The SSL VPN of a `FortiGate`, spoken by a program of its own around `libopenconnect`. Its source is in `openconnect/`.

#[cfg(unix)]
mod driver;
#[cfg(unix)]
mod process;
#[cfg(any(unix, test))]
mod tells;
#[cfg(unix)]
mod turns;
#[cfg(any(unix, test))]
mod words;

#[cfg(unix)]
pub use driver::OpenConnect;

/// The last words of a process that did not get into its cage, in the place of the program that was to be there.
#[cfg(unix)]
pub fn say_why(error: &std::io::Error) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::fd::AsFd;
    let mut line = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    line.write_all(&words::line("detail", &error.to_string()))?;
    line.write_all(&words::line("ended", "cage"))
}
