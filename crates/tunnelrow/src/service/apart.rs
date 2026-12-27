//! Adapters in a process of their own. It runs as a user without rights, so a mistake in reading what a hostile
//! server says is not a mistake with the rights of root.

use super::drivers::Hands;
use super::{AtomicBool, Event, Id, Node, SocketAddr, UdpSocket, threads};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel, sync_channel};
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::Adapter;
use tunnelrow_core::apart::{About, Order, Reply, read_value, write_value};
use tunnelrow_core::kind::{News, Outside, Protocol, Server};
use tunnelrow_core::l2tp::Device as L2tp;
use tunnelrow_core::profile::{Kind, Profile, Secrets};
use tunnelrow_system::command;

const TICK: Duration = Duration::from_millis(200);
const GOODBYE: Duration = Duration::from_millis(300);
/// How long a server gets to answer a goodbye, while everything else goes on.
const FAREWELL: Duration = Duration::from_millis(1500);
const PATIENCE: Duration = Duration::from_secs(10);
/// Packets that wait for the other process. More are dropped, as on any network.
const MOST_WAITING: usize = 1024;

/// What the other process starts with.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Beginning {
    pub(super) profile: Profile,
    pub(super) secrets: Secrets,
    pub(super) servers: Vec<SocketAddr>,
    pub(super) local: Option<IpAddr>,
    /// The largest packet of the network that it runs over.
    pub(super) outer: u16,
}

/// How often a goodbye goes on.
const SHORT: Duration = Duration::from_millis(20);

/// A VPN that is switched off, and says goodbye next to everything else.
pub(super) struct Leaving {
    pub(super) id: Id,
    pub(super) turn: u64,
    pub(super) apart: Apart,
    pub(super) servers: Vec<Server>,
    sockets: Vec<(bool, Arc<UdpSocket>)>,
    alive: Arc<AtomicBool>,
    end: Instant,
}

impl Leaving {
    /// Nothing for a VPN that says goodbye through another one, or over TCP.
    pub(super) fn new(node: &mut Node) -> Option<Self> {
        if node.sockets.is_empty() || node.stream.is_some() {
            return None;
        }
        let (id, apart) = (node.id?, node.apart.take()?);
        apart.order(Order::Leave);
        let address = |address: &SocketAddr| Server {
            address: *address,
            protocol: Protocol::Udp,
        };
        Some(Self {
            id,
            turn: node.turn,
            apart,
            servers: node.servers.iter().flatten().map(address).collect(),
            sockets: std::mem::take(&mut node.sockets),
            alive: std::mem::replace(&mut node.alive, Arc::new(AtomicBool::new(false))),
            end: Instant::now() + FAREWELL,
        })
    }

    pub(super) fn send(&self, to: SocketAddr, data: &[u8]) {
        let allowed = self.servers.iter().any(|server| server.address == to);
        let mut sockets = self.sockets.iter().filter(|(six, _)| *six == to.is_ipv6());
        if let Some((_, socket)) = sockets.next().filter(|_| allowed) {
            let _ = socket.send_to(data, to);
        }
    }

    pub(super) fn is_late(&self) -> bool {
        Instant::now() >= self.end
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
    }
}

/// The process of one VPN.
pub(super) struct Apart {
    orders: Sender<Order>,
    waiting: Arc<AtomicUsize>,
    goodbye: Receiver<Vec<(SocketAddr, Vec<u8>)>>,
    child: Child,
    ours: UnixStream,
}

/// A user that owns nothing.
fn nobody() -> io::Result<(u32, u32)> {
    let user = nix::unistd::User::from_name("nobody").map_err(io::Error::from)?;
    let user = user.ok_or_else(|| io::Error::other("there is no user called nobody"))?;
    if user.uid.is_root() || user.gid.as_raw() == 0 {
        return Err(io::Error::other("the user nobody has rights"));
    }
    Ok((user.uid.as_raw(), user.gid.as_raw()))
}

impl Apart {
    pub(super) fn start(beginning: &Beginning, hands: Hands) -> io::Result<Self> {
        let (user, group) = nobody()?;
        let program = std::env::current_exe()?;
        let (ours, theirs) = UnixStream::pair()?;
        let mut command = Command::new(program);
        command
            .args(["service", "speak"])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .uid(user)
            .gid(group);
        let child = command::spawn(&mut command)?;
        drop(command);
        let mut out = BufWriter::new(ours.try_clone()?);
        write_value(&mut out, beginning)?;
        out.flush()?;
        let (orders, heard) = channel::<Order>();
        let waiting = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&waiting);
        threads::spawn("apart-out", move || {
            while let Ok(order) = heard.recv() {
                let mut written = Ok(());
                for order in std::iter::once(order).chain(heard.try_iter()) {
                    if matches!(order, Order::Packet(_) | Order::Far { .. }) {
                        count.fetch_sub(1, Ordering::Relaxed);
                    }
                    written = written.and_then(|()| order.write(&mut out));
                }
                if written.and_then(|()| out.flush()).is_err() {
                    return;
                }
            }
        })?;
        let (tell, goodbye) = sync_channel(1);
        let mut from = BufReader::with_capacity(1 << 17, ours.try_clone()?);
        threads::spawn("apart-in", move || {
            let mut last = Vec::new();
            loop {
                match Reply::read(&mut from) {
                    Ok(Reply::Bye) => {
                        let _ = tell.send(last);
                        return;
                    }
                    Ok(reply) if hands.is_alive() => {
                        let turn = hands.turn;
                        hands.send(Event::Did { turn, reply });
                    }
                    // The service says goodbye and does not look at other things meanwhile.
                    Ok(Reply::Send { to, data }) => last.push((to, data)),
                    Ok(_) => {}
                    Err(_) => {
                        let reason = "the part that speaks with the server stopped".to_owned();
                        let (turn, news) = (hands.turn, News::Ended { reason });
                        hands.send(Event::Did {
                            turn,
                            reply: Reply::Tell(news),
                        });
                        return;
                    }
                }
            }
        })?;
        Ok(Self {
            orders,
            waiting,
            goodbye,
            child,
            ours,
        })
    }

    pub(super) fn order(&self, order: Order) {
        if matches!(order, Order::Packet(_) | Order::Far { .. })
            && self.waiting.fetch_add(1, Ordering::Relaxed) >= MOST_WAITING
        {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let _ = self.orders.send(order);
    }

    /// The last messages for the server. The hands have to be let go of before this.
    pub(super) fn close(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.order(Order::Close);
        self.goodbye.recv_timeout(GOODBYE).unwrap_or_default()
    }
}

impl Drop for Apart {
    fn drop(&mut self) {
        let _ = self.ours.shutdown(Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The other process: from its first to its last word. It only has its standard input.
pub(crate) fn speak() -> anyhow::Result<()> {
    use std::os::fd::AsFd;
    let line = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    drop_rights()?;
    let mut from = BufReader::with_capacity(1 << 17, line.try_clone()?);
    let mut out = BufWriter::with_capacity(1 << 17, line);
    let beginning: Beginning = read_value(&mut from)?;
    let mut adapter = match make(&beginning) {
        Ok(adapter) => adapter,
        Err(reason) => {
            Reply::Tell(News::Ended { reason }).write(&mut out)?;
            return Ok(out.flush()?);
        }
    };
    drop(beginning);
    let (sender, orders) = sync_channel(MOST_WAITING);
    threads::spawn("orders", move || {
        while let Ok(order) = Order::read(&mut from) {
            if sender.send(order).is_err() {
                return;
            }
        }
    })?;
    let mut said = About::of(adapter.as_ref(), Instant::now());
    Reply::About(said).write(&mut out)?;
    let mut ticked = Instant::now();
    let mut leaving = false;
    loop {
        let wait = if leaving {
            SHORT
        } else {
            TICK.saturating_sub(ticked.elapsed())
        };
        let first = match orders.recv_timeout(wait) {
            Ok(order) => Some(order),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let mut actions = Vec::new();
        let mut going = true;
        for order in first.into_iter().chain(orders.try_iter().take(64)) {
            let slowly = order == Order::Leave;
            leaving |= slowly;
            going &= order.act(adapter.as_mut(), Instant::now(), &mut actions) || slowly;
        }
        if !going {
            // There is no time for answers, so the end of the goodbye comes with its start.
            adapter.leave(Instant::now() + FAREWELL, &mut actions);
        } else if leaving {
            going = !adapter.leave(Instant::now(), &mut actions);
        }
        if going && !leaving && ticked.elapsed() >= TICK {
            ticked = Instant::now();
            adapter.tick(ticked, &mut actions);
        }
        let about = About::of(adapter.as_ref(), Instant::now());
        // Before the news, because an offer is looked at together with the room that is needed.
        if about.is_news(&said) {
            said = about;
            Reply::About(about).write(&mut out)?;
        }
        for reply in actions.into_iter().filter_map(Reply::from_action) {
            reply.write(&mut out)?;
        }
        if !going {
            Reply::Bye.write(&mut out)?;
        }
        out.flush()?;
        if !going {
            return Ok(());
        }
    }
}

/// No new rights, no memory for others to look at, no files.
fn drop_rights() -> anyhow::Result<()> {
    use nix::sys::resource::{Resource, setrlimit};
    anyhow::ensure!(
        !nix::unistd::geteuid().is_root(),
        "this part does not run as root"
    );
    #[cfg(target_os = "linux")]
    {
        nix::sys::prctl::set_no_new_privs()?;
        nix::sys::prctl::set_dumpable(false)?;
    }
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    setrlimit(Resource::RLIMIT_FSIZE, 0, 0)?;
    Ok(())
}

/// The one place that names the adapters for this process.
fn make(beginning: &Beginning) -> Result<Box<dyn Adapter>, String> {
    let Beginning {
        profile,
        secrets,
        servers,
        ..
    } = beginning;
    match (&profile.kind, secrets) {
        (Kind::OpenVpn(openvpn), Secrets::Texts(texts)) => {
            let start = tunnelrow_openvpn::Start {
                profile: openvpn,
                texts,
                servers: servers.clone(),
            };
            Ok(Box::new(tunnelrow_openvpn::Session::new(start)?))
        }
        (Kind::L2tp(l2tp), Secrets::Texts(texts)) => {
            let (Some(server), Some(local)) = (servers.first(), beginning.local) else {
                return Err("no way to the server".to_owned());
            };
            Ok(Box::new(L2tp::new(
                l2tp.clone(),
                profile.offer.clone(),
                texts.clone(),
                server.ip(),
                local,
                beginning.outer,
            )))
        }
        _ => Err("this version cannot connect to this kind of VPN".to_owned()),
    }
}

/// A connection over TCP for a protocol whose messages have their length in front.
pub(super) struct Stream {
    messages: Sender<Option<(SocketAddr, Vec<u8>)>>,
}

impl Stream {
    pub(super) fn start(hands: Hands) -> io::Result<Self> {
        let (messages, heard) = channel();
        threads::spawn("stream", move || carry(&Arc::new(hands), &heard))?;
        Ok(Self { messages })
    }

    pub(super) fn send(&self, to: SocketAddr, data: Vec<u8>) {
        let _ = self.messages.send(Some((to, data)));
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.messages.send(None);
    }
}

fn carry(hands: &Arc<Hands>, heard: &Receiver<Option<(SocketAddr, Vec<u8>)>>) {
    let mut open: Option<(SocketAddr, TcpStream)> = None;
    let mut refused: Option<Instant> = None;
    let hang_up = |open: &mut Option<(SocketAddr, TcpStream)>| {
        if let Some((_, stream)) = open.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    };
    while let Ok(Some((to, data))) = heard.recv() {
        if refused.is_some_and(|at| at.elapsed() < TICK) {
            // What was still meant for the connection that is gone.
            continue;
        }
        let result = (|| {
            if open.as_ref().is_none_or(|(server, _)| *server != to) {
                hang_up(&mut open);
                let stream = hands.tcp(to, PATIENCE)?;
                stream.set_write_timeout(Some(PATIENCE))?;
                let (reader, hands) = (stream.try_clone()?, Arc::clone(hands));
                threads::spawn("stream-in", move || listen(reader, to, &hands))?;
                open = Some((to, stream));
            }
            let length = u16::try_from(data.len()).map_err(io::Error::other)?;
            let (_, stream) = open.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            stream.write_all(&[&length.to_be_bytes()[..], &data].concat())
        })();
        if result.is_err() {
            hang_up(&mut open);
            refused = Some(Instant::now());
            broken(hands);
        }
    }
    hang_up(&mut open);
}

fn broken(hands: &Hands) {
    hands.send(Event::Broken { turn: hands.turn });
}

fn listen(mut stream: TcpStream, from: SocketAddr, hands: &Hands) {
    use io::Read;
    let mut head = [0; 2];
    while hands.is_alive() && stream.read_exact(&mut head).is_ok() {
        let mut data = vec![0; usize::from(u16::from_be_bytes(head))];
        let turn = hands.turn;
        if stream.read_exact(&mut data).is_err() || !hands.send(Event::Came { turn, from, data }) {
            break;
        }
    }
    broken(hands);
}
