//! Where the service keeps its things.

use std::path::PathBuf;

#[cfg(target_os = "macos")]
mod system {
    pub(super) const STATE: &str = "/Library/Application Support/tunnelrow";
    pub(super) const RUN: &str = "/var/run/tunnelrow";
    pub(super) const PROGRAM: &str = "/Library/PrivilegedHelperTools/tunnelrow";
    pub(super) const SERVICE: &str = "/Library/LaunchDaemons/io.github.umpty.tunnelrow.plist";
}

#[cfg(not(target_os = "macos"))]
mod system {
    pub(super) const STATE: &str = "/var/lib/tunnelrow";
    pub(super) const RUN: &str = "/run/tunnelrow";
    pub(super) const PROGRAM: &str = "/usr/local/libexec/tunnelrow";
    pub(super) const SERVICE: &str = "/etc/systemd/system/tunnelrow.service";
}

pub const PROGRAM: &str = system::PROGRAM;
pub const SERVICE: &str = system::SERVICE;

/// The name of the program that speaks SSL VPNs. It always lies next to the service.
pub const OPENCONNECT: &str = "tunnelrow-openconnect";

/// The program that speaks SSL VPNs, when it is there.
pub fn openconnect() -> Option<PathBuf> {
    let own = std::env::current_exe().ok()?;
    // Package managers only put a link where people start it.
    [own.canonicalize().ok()?, own]
        .iter()
        .map(|own| own.with_file_name(OPENCONNECT))
        .find(|path| path.is_file())
}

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

/// What the system was changed into: on the disk, and where it goes away when the machine starts again.
pub fn journal() -> [PathBuf; 2] {
    [state(), run()].map(|place| place.join("changes.json"))
}

/// There while the firewall holds something back, also when the service is dead. Everybody can see it, and it goes
/// away with the firewall when the machine starts again.
pub fn held() -> PathBuf {
    run().join("held")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_away_with_a_restart_is_not_next_to_what_stays() {
        let [stays, goes] = journal();
        assert!(stays.starts_with(state()) && goes.starts_with(run()));
        assert!(socket().starts_with(run()) && held().starts_with(run()));
        assert!(!run().starts_with(state()) && !state().starts_with(run()));
    }
}
