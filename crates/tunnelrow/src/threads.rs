//! What waits: for packets, for requests, for changes of the network. Each has a thread and tells the one loop.

use crate::backlog::{Backlog, Place};
use std::fs::{File, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg(target_os = "macos")]
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tunnelrow_core::apart;
use tunnelrow_core::control::{LONGEST_LINE, Reply, Request};
use tunnelrow_core::dns;
use tunnelrow_core::engine::Id;
use tunnelrow_core::kind::{News, Purpose, Server};
use tunnelrow_core::text::{Domain, Name};
use tunnelrow_system::command::{self, find};
use tunnelrow_system::device::Reader;
use tunnelrow_system::socket;

const MOST_GUESTS: usize = 16;
/// Root can always get in, also when programs of the owner hold every other place.
const MOST_OF_ROOT: usize = 8;
const GUEST_LIFE: Duration = Duration::from_secs(60);
/// Bytes from one socket that wait for the loop, and what a datagram costs besides its own.
const MOST_FAR: usize = 8 << 20;
const SMALL: usize = 512;
const QUIET: Duration = Duration::from_secs(5);
const ANSWER: Duration = Duration::from_secs(2);
const CALM: Duration = Duration::from_millis(400);
const FULL: Duration = Duration::from_micros(200);

pub(crate) enum Event {
    /// A packet of a program on this machine.
    Near(Vec<u8>),
    Far(Far),
    Asked {
        request: Box<Request>,
        reply: SyncSender<Reply>,
    },
    /// Something about the network changed.
    Moved,
    Found {
        vpn: Name,
        peer: usize,
        found: Result<Vec<IpAddr>, String>,
    },
    /// Something that the driver of a VPN says. `turn` is that of the start, so that nothing old counts.
    News {
        turn: u64,
        news: News,
    },
    /// What the process of an adapter says.
    Did {
        turn: u64,
        reply: apart::Reply,
        place: Option<Place>,
    },
    /// A message of a server over TCP.
    Came {
        turn: u64,
        from: SocketAddr,
        data: Vec<u8>,
        _place: Place,
    },
    /// The connection over TCP is gone.
    Broken {
        turn: u64,
        connection: u64,
    },
    /// A driver wants to talk to a server, or only wants to know what the network is.
    Open {
        turn: u64,
        server: Option<Server>,
        reply: SyncSender<Way>,
    },
    /// A driver sends a text that is kept, and first wants that written down.
    Sending {
        turn: u64,
        purpose: Purpose,
        reply: SyncSender<()>,
    },
    Stop,
}

/// The way out of this machine, around our own interface. Or into it, for a VPN behind another one: then our own
/// table leads every server that was opened into the VPN before it, and `interface` is our own.
#[derive(Debug, Clone, Default)]
pub(crate) struct Way {
    pub(crate) interface: String,
    pub(crate) resolvers: Vec<IpAddr>,
    pub(crate) inside: bool,
}

impl Way {
    pub(crate) fn is_closed(&self) -> bool {
        self.interface.is_empty()
    }

    /// A socket that only talks to this server.
    pub(crate) fn toward(&self, server: SocketAddr) -> io::Result<UdpSocket> {
        let socket = if self.inside {
            socket::inside(server, &self.interface)?
        } else {
            socket::outside(server, &self.interface)?
        };
        socket.connect(server)?;
        Ok(socket)
    }
}

/// A datagram from a server.
pub(crate) struct Far {
    pub(crate) tunnel: Id,
    pub(crate) from: SocketAddr,
    pub(crate) data: Vec<u8>,
    /// What waits for the loop has a limit for each socket.
    pub(crate) _place: Place,
}

pub(crate) struct Lookup {
    pub(crate) vpn: Name,
    pub(crate) peer: usize,
    pub(crate) domain: Domain,
    pub(crate) way: Way,
}

#[cfg(target_os = "macos")]
const LOG: &str = "/Library/Logs/tunnelrow.log";
#[cfg(target_os = "macos")]
const MOST_LOG: u64 = 8 << 20;

/// Begins the log anew when it is too large, and keeps what was in it once. `log` has to be the file at this place.
#[cfg(any(target_os = "macos", test))]
fn turn_over(log: &File, place: &Path, most: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let ours = log.metadata()?;
    if !ours.is_file() || ours.len() <= most {
        return Ok(());
    }
    let file = File::options().read(true).write(true).open(place)?;
    let there = file.metadata()?;
    if (there.dev(), there.ino()) != (ours.dev(), ours.ino()) {
        return Ok(());
    }
    let mut before = File::create(place.with_extension("before.log"))?;
    let kept = io::copy(&mut Read::take(&file, most * 2), &mut before);
    file.set_len(0)?;
    kept.map(drop)
}

/// One line for the log of the system. Never a key, an address or a name of the DNS that somebody visits.
pub(crate) fn log(text: &str) {
    #[cfg(target_os = "macos")]
    if let Ok(log) = io::stderr().as_fd().try_clone_to_owned() {
        // Nobody else looks after that file. Without room for the old lines the new ones still count.
        let _ = turn_over(&File::from(log), Path::new(LOG), MOST_LOG);
    }
    let _ = writeln!(io::stderr().lock(), "tunnelrow: {text}");
}

pub(crate) fn random() -> u16 {
    let mut bytes = [0; 2];
    let read = File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes));
    if read.is_err() {
        bytes = std::process::id().to_ne_bytes()[..2]
            .try_into()
            .unwrap_or([1, 7]);
    }
    u16::from_ne_bytes(bytes)
}

#[derive(Debug, thiserror::Error)]
#[error("the service of tunnelrow runs already")]
pub(crate) struct Runs;

/// Makes sure that no second service runs. The lock goes with the process. `None` when no lock can be made, which must
/// not keep anybody from having a guard or from taking it away.
pub(crate) fn only_one(path: &Path) -> Result<Option<File>, Runs> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path);
    match file.map(|file| file.try_lock().map(|()| file)) {
        Ok(Err(TryLockError::WouldBlock)) => Err(Runs),
        Ok(Ok(file)) => Ok(Some(file)),
        Ok(Err(TryLockError::Error(error))) | Err(error) => {
            log(&format!("{}: {error}", path.display()));
            Ok(None)
        }
    }
}

pub(crate) fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(work)
        .map(drop)
}

/// The thread ends with the device.
pub(crate) fn listen_near(
    mut reader: Reader,
    events: &SyncSender<Event>,
) -> io::Result<JoinHandle<()>> {
    let events = events.clone();
    thread::Builder::new()
        .name("near".to_owned())
        .spawn(move || {
            let mut buffer = Vec::new();
            while reader.receive(&mut buffer).is_ok() {
                let mut event = Event::Near(buffer.clone());
                // The one loop may be waiting for the end of this thread, so it never waits for that loop.
                while let Err(error) = events.try_send(event) {
                    match error {
                        TrySendError::Full(back) if !reader.ended() => event = back,
                        _ => return,
                    }
                    thread::sleep(FULL);
                }
            }
        })
}

pub(crate) fn listen_far(
    tunnel: Id,
    socket: &Arc<UdpSocket>,
    alive: &Arc<AtomicBool>,
    events: &SyncSender<Event>,
) -> io::Result<()> {
    let (socket, alive, events) = (Arc::clone(socket), Arc::clone(alive), events.clone());
    socket.set_read_timeout(Some(QUIET))?;
    spawn("far", move || {
        let mut buffer = vec![0; 65_535];
        let backlog = Backlog::new(MOST_FAR);
        while alive.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((length, from)) => {
                    let data = buffer[..length].to_vec();
                    // Without room it is dropped, as every network does.
                    let Some(place) = backlog.take(length + SMALL) else {
                        continue;
                    };
                    let far = Far {
                        tunnel,
                        from,
                        data,
                        _place: place,
                    };
                    if events.send(Event::Far(far)).is_err() {
                        return;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                // An answer that a server is not there also ends up here.
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    })
}

/// Asks the DNS servers of the network of this machine, around our own interface.
pub(crate) fn look_up(lookup: Lookup, events: &SyncSender<Event>) {
    let events = events.clone();
    let _ = spawn("lookup", move || {
        let found = ask_outside(&lookup.domain, &lookup.way);
        let _ = events.send(Event::Found {
            vpn: lookup.vpn,
            peer: lookup.peer,
            found,
        });
    });
}

pub(crate) fn ask_outside(domain: &Domain, way: &Way) -> Result<Vec<IpAddr>, String> {
    let mut problem = "this network names no DNS server".to_owned();
    for server in &way.resolvers {
        let mut found = Vec::new();
        for kind in [dns::A, dns::AAAA] {
            match ask_one(SocketAddr::new(*server, 53), domain, way, kind) {
                Ok(addresses) => found.extend(addresses),
                Err(error) => problem = error,
            }
        }
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Err(problem)
}

fn ask_one(
    server: SocketAddr,
    domain: &Domain,
    way: &Way,
    kind: u16,
) -> Result<Vec<IpAddr>, String> {
    let failed = |error: io::Error| format!("no answer from the DNS server: {error}");
    let socket = way.toward(server).map_err(failed)?;
    let id = random();
    socket.send(&dns::ask(id, domain, kind)).map_err(failed)?;
    let started = Instant::now();
    let mut buffer = [0; 4096];
    while let Some(left) = ANSWER
        .checked_sub(started.elapsed())
        .filter(|left| !left.is_zero())
    {
        socket.set_read_timeout(Some(left)).map_err(failed)?;
        let length = socket
            .recv(&mut buffer)
            .map_err(|_| "no answer from the DNS server".to_owned())?;
        if let Some(found) = dns::addresses(&buffer[..length], id, domain, kind) {
            return found.map_err(|error| error.to_string());
        }
    }
    Err("no answer from the DNS server".to_owned())
}

/// Opens the place where requests come in. Only the owner and root are heard.
pub(crate) fn listen_control(
    directory: &Path,
    owner: u32,
    events: &SyncSender<Event>,
) -> anyhow::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(directory)?;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))?;
    let path = directory.join("control");
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    nix::unistd::chown(&path, Some(nix::unistd::Uid::from_raw(owner)), None)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let events = events.clone();
    let (guests, of_root) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    spawn("control", move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            let Some(user) = socket::peer(&stream)
                .ok()
                .filter(|user| *user == owner || *user == 0)
            else {
                continue;
            };
            let (guests, most) = if user == 0 {
                (&of_root, MOST_OF_ROOT)
            } else {
                (&guests, MOST_GUESTS)
            };
            if guests.load(Ordering::Relaxed) >= most {
                refuse(&stream, "too many programs ask at the same time");
                continue;
            }
            guests.fetch_add(1, Ordering::Relaxed);
            let (count, events) = (Arc::clone(guests), events.clone());
            let started = spawn("guest", move || {
                serve(&stream, &events);
                count.fetch_sub(1, Ordering::Relaxed);
            });
            if started.is_err() {
                guests.fetch_sub(1, Ordering::Relaxed);
            }
        }
    })?;
    Ok(())
}

fn refuse(mut stream: &UnixStream, reason: &str) {
    let reason = reason.to_owned();
    if let Ok(mut text) = serde_json::to_vec(&Reply::Refused { reason }) {
        text.push(b'\n');
        // Whoever asked may be gone, and nobody waits for them.
        let _ = stream
            .set_nonblocking(true)
            .and_then(|()| stream.write_all(&text));
    }
}

/// Tells systemd that the guard is in place, so that the network can come. Other systems do not ask.
pub(crate) fn tell_ready() {
    #[cfg(target_os = "linux")]
    if let Some(place) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let place = place.as_bytes();
        let address = match place.strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name),
            None => SocketAddr::from_pathname(std::ffi::OsStr::from_bytes(place)),
        };
        let told =
            address.and_then(|address| UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address));
        if let Err(error) = told {
            log(&format!("systemd was not told: {error}"));
        }
    }
}

fn serve(stream: &UnixStream, events: &SyncSender<Event>) {
    let limits = stream
        .set_read_timeout(Some(GUEST_LIFE))
        .and_then(|()| stream.set_write_timeout(Some(GUEST_LIFE)));
    if limits.is_err() {
        return;
    }
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = zeroize::Zeroizing::new(Vec::new());
        match reader
            .by_ref()
            .take(LONGEST_LINE)
            .read_until(b'\n', &mut line)
        {
            Ok(length) if length > 0 && line.ends_with(b"\n") => {}
            _ => return,
        }
        let reply = match serde_json::from_slice::<Request>(&line) {
            Ok(request) => {
                let (reply, answer) = sync_channel(1);
                if events
                    .send(Event::Asked {
                        request: Box::new(request),
                        reply,
                    })
                    .is_err()
                {
                    return;
                }
                let Ok(answer) = answer.recv() else { return };
                answer
            }
            Err(error) => Reply::Refused {
                reason: format!("not understood: {error}"),
            },
        };
        let Ok(mut text) = serde_json::to_vec(&reply) else {
            return;
        };
        text.push(b'\n');
        let mut stream = stream;
        if stream.write_all(&text).is_err() {
            return;
        }
    }
}

/// Whether a line of the system is about a change that can matter. On macOS most are about single hosts that
/// somebody talked to, or about our own questions, which would then lead to the next question.
fn matters(line: &str) -> bool {
    if !cfg!(target_os = "macos") {
        return true;
    }
    let changes = [
        "RTM_ADD:",
        "RTM_DELETE:",
        "RTM_CHANGE:",
        "RTM_NEWADDR:",
        "RTM_DELADDR:",
        "RTM_IFINFO:",
    ];
    changes.iter().any(|kind| line.starts_with(kind))
        && !line.contains("LLINFO")
        && !line.contains("WASCLONED")
}

/// Tells about every change of the network, a moment after the last one of a row.
pub(crate) fn watch_network(events: &SyncSender<Event>) {
    let (tool, arguments): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("route", &["-n", "monitor"])
    } else {
        ("ip", &["monitor", "link", "address", "route"])
    };
    let (lines, heard) = sync_channel::<()>(1);
    let _ = spawn("monitor", move || {
        loop {
            let child = find(tool).and_then(|path| {
                command::spawn(
                    Command::new(path)
                        .args(arguments)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null()),
                )
                .ok()
            });
            if let Some(mut child) = child {
                if let Some(output) = child.stdout.take() {
                    for line in BufReader::new(output).split(b'\n').map_while(Result::ok) {
                        if matters(&String::from_utf8_lossy(&line)) {
                            let _ = lines.try_send(());
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = lines.try_send(());
            thread::sleep(QUIET);
        }
    });
    let events = events.clone();
    let _ = spawn("moved", move || {
        while heard.recv().is_ok() {
            thread::sleep(CALM);
            let _ = heard.try_recv();
            if events.send(Event::Moved).is_err() {
                return;
            }
        }
    });
}

pub(crate) fn watch_signals(events: &SyncSender<Event>) -> io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let mut signals = signal_hook::iterator::Signals::new([SIGHUP, SIGINT, SIGTERM])?;
    let events = events.clone();
    spawn("signals", move || {
        if signals.forever().next().is_some() {
            let _ = events.send(Event::Stop);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{File, Path, turn_over};
    use std::io::Write;
    #[cfg(target_os = "macos")]
    #[test]
    fn our_own_questions_are_no_change_of_the_network() {
        for (line, matters) in [
            (
                "RTM_GET: Report Metrics: len 184, pid: 7, seq 1, errno 0, flags:<UP,GATEWAY,DONE,STATIC>",
                false,
            ),
            (
                "RTM_ADD: Add Route: len 148, pid: 0, seq 0, errno 0, flags:<UP,HOST,DONE,LLINFO,WASCLONED>",
                false,
            ),
            (
                "RTM_ADD: Add Route: len 148, pid: 0, seq 0, errno 0, flags:<UP,GATEWAY,DONE,STATIC>",
                true,
            ),
            (
                "RTM_NEWADDR: address being added to iface: len 96, metric 0, flags:<UP>",
                true,
            ),
            ("sockaddrs: <DST,GATEWAY,NETMASK>", false),
        ] {
            assert_eq!(super::matters(line), matters, "{line}");
        }
    }

    #[test]
    fn a_log_that_is_too_large_begins_anew() {
        let directory = tempfile::tempdir().unwrap();
        let place = directory.path().join("some.log");
        let mut log = File::options()
            .append(true)
            .create(true)
            .open(&place)
            .unwrap();
        let mut size = 0;
        for number in 0..1000 {
            writeln!(log, "line {number}").unwrap();
            turn_over(&log, &place, 1000).unwrap();
            size = size.max(std::fs::metadata(&place).unwrap().len());
        }
        assert!(size <= 1000);
        let text = |place: &Path| std::fs::read_to_string(place).unwrap();
        let before = text(&place.with_extension("before.log"));
        assert!(before.lines().count() > 50 && (before + &text(&place)).ends_with("line 999\n"));
        // Another file at that place is not touched.
        std::fs::remove_file(&place).unwrap();
        std::fs::write(&place, "x".repeat(5000)).unwrap();
        writeln!(log, "{}", "y".repeat(2000)).unwrap();
        turn_over(&log, &place, 1000).unwrap();
        assert_eq!(text(&place).len(), 5000);
    }
}
