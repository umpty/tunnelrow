//! Putting the service in place and taking it away.

use crate::store::Store;
use crate::threads::only_one;
use anyhow::{Context, bail, ensure};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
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
        "[Unit]\nDescription=tunnelrow\nDefaultDependencies=no\nRequiresMountsFor=/var/lib/tunnelrow /usr/local/libexec\nAfter=systemd-modules-load.service systemd-sysctl.service systemd-remount-fs.service systemd-tmpfiles-setup-dev.service nftables.service\nWants=network-pre.target\nBefore=network-pre.target shutdown.target\nConflicts=shutdown.target\nStartLimitIntervalSec=0\n\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=30\nTimeoutStopSec=10\nExecStart={} service run --owner {owner}\nRestart=always\nOOMPolicy=continue\nRestartSec=1\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL\nNoNewPrivileges=yes\nProtectSystem=no\nProtectHome=yes\nRestrictSUIDSGID=yes\nMemoryDenyWriteExecute=yes\nLockPersonality=yes\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n",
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
    if !Path::new("/run/systemd/system").exists() {
        return Ok(());
    }
    // Also one whose description is gone: systemd still knows it. It fails when it knows nothing.
    let stopped = run("systemctl", &["stop", UNIT], None);
    if run("systemctl", &["is-active", "--quiet", UNIT], None).is_ok() {
        stopped?;
        bail!("the service did not stop");
    }
    Ok(())
}

/// Takes back that it starts with the machine. A description that is damaged is no reason to leave anything else.
fn forget_start() {
    #[cfg(not(target_os = "macos"))]
    if run("systemctl", &["disable", UNIT], None).is_err() {
        let _ = remove(&Path::new("/etc/systemd/system/multi-user.target.wants").join(UNIT));
    }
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

/// Puts a copy of this program next to the installed one and looks whether it runs. `None` when this is that one.
fn copy_program(from: &Path, to: &Path) -> anyhow::Result<Option<PathBuf>> {
    if from == to {
        return Ok(None);
    }
    let bytes = fs::read(from).with_context(|| from.display().to_string())?;
    let next = beside(&to.display().to_string(), "next");
    if let Some(directory) = next.parent() {
        if !directory.exists() {
            fs::create_dir_all(directory)?;
            // Whatever the mask of the user is: a part of this program runs without rights and has to get here.
            fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
        }
        let meta = fs::metadata(directory)?;
        ensure!(
            meta.mode() & 0o001 != 0,
            "{0} can only be entered by root, and a part of tunnelrow runs without rights. Allow it with: sudo chmod 755 {0}",
            directory.display()
        );
        ensure!(
            meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "{} can be changed by others than root",
            directory.display()
        );
    }
    let made = write_whole(&next, &bytes)
        .and_then(|()| fs::set_permissions(&next, fs::Permissions::from_mode(0o755)))
        .with_context(|| next.display().to_string())
        .and_then(|()| {
            // The other one runs in its cage and nowhere else.
            if to != Path::new(places::PROGRAM) {
                return Ok(());
            }
            let said = std::process::Command::new(&next)
                .arg("--version")
                .output()?;
            ensure!(
                said.status.success(),
                "the copy of the program does not run"
            );
            Ok(())
        });
    if made.is_err() {
        remove(&next)?;
    }
    made.map(|()| Some(next))
}

fn openconnect_at() -> PathBuf {
    Path::new(places::PROGRAM).with_file_name(places::OPENCONNECT)
}

fn beside(path: &str, word: &str) -> PathBuf {
    PathBuf::from(format!("{path}.{word}"))
}

/// Starts what is in place, and waits until it answers.
fn begin() -> anyhow::Result<()> {
    // One that was killed leaves its socket behind.
    remove(&places::socket())?;
    start()?;
    wait(
        "the service was started and does not answer. Its log says why",
        || tunnelrow_client::service::status().is_ok(),
    )
}

/// Copies this program to a place that only root can write, and lets the system run it. Everything that needs room on
/// the disk is done while the service of before still runs, and when the new one does not start that one comes back.
pub(crate) fn install(owner: u32) -> anyhow::Result<()> {
    root()?;
    let missing = System::missing();
    ensure!(
        missing.is_empty(),
        "these tools of the system are not there: {}",
        missing.join(", ")
    );
    let next = copy_program(&std::env::current_exe()?, Path::new(places::PROGRAM))?;
    let other = openconnect_at();
    let from = places::openconnect();
    let next_other = match &from {
        Some(from) => copy_program(from, &other)?,
        None => None,
    };
    let files = [
        (next_other, other.as_path()),
        (next, Path::new(places::PROGRAM)),
        (
            Some(beside(places::SERVICE, "next")),
            Path::new(places::SERVICE),
        ),
    ];
    let mut result = put(owner, &files);
    if result.is_ok() && from.is_none() {
        // An older one would stay behind and be used with this version.
        result = remove(&other);
    }
    for (next, path) in &files {
        remove(&beside(&path.display().to_string(), "before"))?;
        if let Some(next) = next {
            remove(next)?;
        }
    }
    result
}

fn put(owner: u32, files: &[(Option<PathBuf>, &Path)]) -> anyhow::Result<()> {
    let description_at = beside(places::SERVICE, "next");
    write_whole(&description_at, description(owner).as_bytes())
        .and_then(|()| fs::set_permissions(&description_at, fs::Permissions::from_mode(0o644)))
        .with_context(|| description_at.display().to_string())?;
    let before = |path: &Path| beside(&path.display().to_string(), "before");
    for (_, path) in files {
        remove(&before(path))?;
        match fs::hard_link(path, before(path)) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error).with_context(|| path.display().to_string());
            }
            _ => {}
        }
    }
    let was_there = [places::PROGRAM, places::SERVICE]
        .iter()
        .all(|path| before(Path::new(path)).exists());
    let started = stop().and_then(|()| {
        for (next, path) in files {
            if let Some(next) = next {
                fs::rename(next, path)?;
            }
        }
        begin()
    });
    let Err(problem) = started else { return Ok(()) };
    if !was_there {
        return Err(problem);
    }
    let again = stop().and_then(|()| {
        for (_, path) in files {
            if before(path).exists() {
                fs::rename(before(path), path)?;
            } else {
                remove(path)?;
            }
        }
        begin()
    });
    match again {
        Ok(()) => Err(problem.context("the version of before runs again")),
        Err(_) => Err(problem.context(
            "the version of before does not start either. If this machine has no internet: sudo tunnelrow service repair",
        )),
    }
}

fn remove(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| path.display().to_string())
        }
        _ => Ok(()),
    }
}

/// Puts the network as it was. It looks at the system itself, so it also works when every file is lost, and fails when
/// anything is left.
fn give_back() -> anyhow::Result<()> {
    let lock = places::state().join("lock");
    // Making a lock needs a place for it. Without one nothing can hold it.
    let _lock = if lock.exists() {
        // One that was stopped a moment ago can still be on its way out.
        wait("the service of tunnelrow still runs. End it first", || {
            only_one(&lock).is_ok()
        })?;
        only_one(&lock)?
    } else {
        None
    };
    if let Ok(program) = std::env::current_exe() {
        // A process that reads a server and does not listen stays when its service is gone.
        tunnelrow_system::cage::sweep_all(&program);
    }
    platform::recover(Journal::open(places::journal()), false)?;
    remove(&places::held())?;
    remove(&places::socket())
}

/// Stops the service and removes it. `forget` also removes the VPNs and their keys. The program goes last: it is what
/// can repair the rest.
pub(crate) fn uninstall(forget: bool) -> anyhow::Result<()> {
    root()?;
    stop()?;
    give_back().context("nothing was removed, because the network is not as it was")?;
    if forget {
        let state = places::state();
        let result = if state.is_dir() {
            fs::remove_dir_all(&state)
        } else {
            fs::remove_file(&state)
        };
        match result {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error).with_context(|| state.display().to_string());
            }
            _ => {}
        }
    }
    let [_, journal] = places::journal();
    remove(&journal)?;
    // Empty by now, and gone with the next start of the machine anyway.
    let _ = fs::remove_dir(places::run());
    forget_start();
    for path in [places::SERVICE, places::PROGRAM] {
        remove(Path::new(path))?;
    }
    remove(&openconnect_at())?;
    #[cfg(not(target_os = "macos"))]
    let _ = run("systemctl", &["daemon-reload"], None);
    Ok(())
}

/// Takes back everything that was changed in the network, for when the service cannot do so itself. It stays stopped
/// until the machine starts again, because it would hold the traffic at once.
pub(crate) fn repair() -> anyhow::Result<()> {
    root()?;
    if tunnelrow_client::service::status().is_ok() {
        bail!("the service runs and takes care of the network itself. Use: tunnelrow off --all");
    }
    let stopped = stop();
    give_back()?;
    stopped
}

/// The way out for somebody whose traffic is held by a service that does not answer: it stops, every VPN is switched
/// off, and the network is as it was.
pub(crate) fn open() -> anyhow::Result<()> {
    root()?;
    let stopped = stop();
    give_back()?;
    stopped?;
    if let Ok(mut store) = Store::open(places::state()) {
        // Otherwise the next service would hold the traffic again at once.
        store
            .switch(Vec::new())
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    }
    Ok(())
}
