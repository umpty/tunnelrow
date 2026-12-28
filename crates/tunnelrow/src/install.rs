//! Putting the service in place and taking it away.

use crate::store::Store;
use anyhow::{Context, bail, ensure};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};
use tunnelrow_client::places;
use tunnelrow_system::command::run;
use tunnelrow_system::journal::{Journal, write_whole};
use tunnelrow_system::platform::{self, System};

/// Longer than the system gives a service to stop.
const PATIENCE: Duration = Duration::from_secs(20);
#[cfg(target_os = "macos")]
const LABEL: &str = "system/io.github.umpty.tunnelrow";
#[cfg(not(target_os = "macos"))]
const UNIT: &str = "tunnelrow.service";

fn root() -> anyhow::Result<()> {
    ensure!(
        nix::unistd::geteuid().is_root(),
        "this needs root. Put sudo before it"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn description(owner: u32) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>io.github.umpty.tunnelrow</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{}</string>\n\t\t<string>service</string>\n\t\t<string>run</string>\n\t\t<string>--owner</string>\n\t\t<string>{owner}</string>\n\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>1</integer>\n\t<key>ExitTimeOut</key>\n\t<integer>10</integer>\n\t<key>ProcessType</key>\n\t<string>Interactive</string>\n\t<key>StandardErrorPath</key>\n\t<string>/Library/Logs/tunnelrow.log</string>\n</dict>\n</plist>\n",
        places::PROGRAM
    )
}

#[cfg(not(target_os = "macos"))]
fn description(owner: u32) -> String {
    format!(
        "[Unit]\nDescription=tunnelrow\nDefaultDependencies=no\nRequiresMountsFor=/var/lib/tunnelrow /usr/local/libexec\nAfter=systemd-modules-load.service systemd-sysctl.service\nWants=network-pre.target\nBefore=network-pre.target shutdown.target\nConflicts=shutdown.target\nStartLimitIntervalSec=0\n\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=30\nTimeoutStopSec=10\nExecStart={} service run --owner {owner}\nRestart=always\nRestartSec=1\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL\nNoNewPrivileges=yes\nProtectSystem=no\nProtectHome=yes\nRestrictSUIDSGID=yes\nMemoryDenyWriteExecute=yes\nLockPersonality=yes\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n",
        places::PROGRAM
    )
}

#[cfg(target_os = "macos")]
fn start() -> anyhow::Result<()> {
    run("launchctl", &["bootstrap", "system", places::SERVICE], None)
        .map(drop)
        .context("the service could not be started")
}

#[cfg(target_os = "macos")]
fn stop() -> anyhow::Result<()> {
    if run("launchctl", &["print", LABEL], None).is_err() {
        return Ok(());
    }
    run("launchctl", &["bootout", LABEL], None)?;
    wait("the service did not stop", || {
        run("launchctl", &["print", LABEL], None).is_err()
    })
}

#[cfg(not(target_os = "macos"))]
fn start() -> anyhow::Result<()> {
    ensure!(
        Path::new("/run/systemd/system").exists(),
        "this system has no systemd. Let your own init run: {} service run --owner <user id>",
        places::PROGRAM
    );
    run("systemctl", &["daemon-reload"], None)?;
    run("systemctl", &["enable", "--now", UNIT], None)
        .map(drop)
        .context("the service could not be started")
}

#[cfg(not(target_os = "macos"))]
fn stop() -> anyhow::Result<()> {
    if Path::new(places::SERVICE).exists() && Path::new("/run/systemd/system").exists() {
        run("systemctl", &["disable", "--now", UNIT], None)?;
    }
    Ok(())
}

fn wait(problem: &str, done: impl Fn() -> bool) -> anyhow::Result<()> {
    let started = Instant::now();
    while !done() {
        if started.elapsed() > PATIENCE {
            bail!("{problem}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// The user who may give orders: the one who typed sudo.
pub(crate) fn owner(given: Option<u32>) -> anyhow::Result<u32> {
    if let Some(owner) = given {
        return Ok(owner);
    }
    let user = std::env::var("SUDO_UID")
        .ok()
        .and_then(|user| user.parse().ok());
    user.context("it is not clear who may use the service. Say so with --owner <user id>")
}

fn copy_program() -> anyhow::Result<()> {
    let from = std::env::current_exe()?;
    if from == Path::new(places::PROGRAM) {
        return Ok(());
    }
    let bytes = fs::read(&from)?;
    let program = Path::new(places::PROGRAM);
    if let Some(directory) = program.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(directory)?;
        let meta = fs::metadata(directory)?;
        ensure!(
            meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "{} can be changed by others than root",
            directory.display()
        );
    }
    write_whole(program, &bytes)?;
    fs::set_permissions(program, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Copies this program to a place that only root can write, and lets the system run it.
pub(crate) fn install(owner: u32) -> anyhow::Result<()> {
    root()?;
    let missing = System::missing();
    ensure!(
        missing.is_empty(),
        "these tools of the system are not there: {}",
        missing.join(", ")
    );
    stop()?;
    copy_program()?;
    write_whole(Path::new(places::SERVICE), description(owner).as_bytes())?;
    fs::set_permissions(places::SERVICE, fs::Permissions::from_mode(0o644))?;
    // One that was killed leaves its socket behind.
    remove(&places::socket())?;
    start()?;
    wait(
        "the service was started and does not answer. Its log says why",
        || tunnelrow_client::service::status().is_ok(),
    )
}

fn remove(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| path.display().to_string())
        }
        _ => Ok(()),
    }
}

/// Stops the service and removes it. `forget` also removes the VPNs and their keys.
pub(crate) fn uninstall(forget: bool) -> anyhow::Result<()> {
    root()?;
    stop()?;
    repair()?;
    for path in [places::SERVICE, places::PROGRAM] {
        remove(Path::new(path))?;
    }
    remove(&places::socket())?;
    if forget {
        match fs::remove_dir_all(places::state()) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

/// Takes back everything that was changed in the network, for when the service cannot do so itself.
pub(crate) fn repair() -> anyhow::Result<()> {
    root()?;
    let state = places::state();
    if !state.exists() {
        if !platform::has_guard() {
            return remove(&places::held());
        }
        fs::DirBuilder::new().mode(0o700).create(&state)?;
    }
    let _lock = crate::threads::only_one(&state.join("lock"))
        .context("it takes care of the network itself. Use: tunnelrow off --all")?;
    platform::recover(Journal::open(state.join("changes.json"))?, false)?;
    remove(&places::held())
}

/// The way out for somebody whose traffic is held by a service that does not answer: it stops, every VPN is switched
/// off, and the network is as it was.
pub(crate) fn open() -> anyhow::Result<()> {
    root()?;
    stop()?;
    // A service that hangs is ended by the system, which takes a moment.
    let lock = places::state().join("lock");
    if lock.exists() {
        wait("the service does not stop", || {
            crate::threads::only_one(&lock).is_ok()
        })?;
    }
    if let Ok(mut store) = Store::open(places::state()) {
        // Otherwise the next service would hold the traffic again at once.
        store
            .switch(Vec::new())
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    }
    repair()
}
