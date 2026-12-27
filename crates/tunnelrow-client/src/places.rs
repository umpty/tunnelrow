//! Where the service keeps its things.

use std::path::PathBuf;

#[cfg(target_os = "macos")]
mod system {
    pub(super) const STATE: &str = "/Library/Application Support/tunnelrow";
    pub(super) const RUN: &str = "/var/run/tunnelrow";
    pub const PROGRAM: &str = "/Library/PrivilegedHelperTools/tunnelrow";
    pub const SERVICE: &str = "/Library/LaunchDaemons/io.github.umpty.tunnelrow.plist";
}

#[cfg(not(target_os = "macos"))]
mod system {
    pub const STATE: &str = "/var/lib/tunnelrow";
    pub const RUN: &str = "/run/tunnelrow";
    pub const PROGRAM: &str = "/usr/local/libexec/tunnelrow";
    pub const SERVICE: &str = "/etc/systemd/system/tunnelrow.service";
}

pub use system::{PROGRAM, SERVICE};

/// Profiles, settings and keys. Only root can look inside.
pub fn state() -> PathBuf {
    PathBuf::from(system::STATE)
}

/// The socket. The directory belongs to root, so nobody else can put a socket there.
pub fn run() -> PathBuf {
    PathBuf::from(system::RUN)
}

pub fn socket() -> PathBuf {
    run().join("control")
}
