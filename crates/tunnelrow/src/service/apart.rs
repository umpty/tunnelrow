//! Adapters in a process of their own. It runs as a user without rights, so a mistake in reading what a hostile
//! server says is not a mistake with the rights of root.

use super::drivers::Hands;
use super::{AtomicBool, Event, Id, Node, SocketAddr, UdpSocket, threads};
use crate::backlog::{Backlog, Place};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::{Adapter, State};
use tunnelrow_core::apart::{About, Order, Reply, read_value, write_value};
use tunnelrow_core::kind::{Known, News, Outside, Protocol, Server};
use tunnelrow_core::l2tp::Device as L2tp;
use tunnelrow_core::profile::{Kind, Profile, Secrets};
use tunnelrow_system::cage::{self, Caged, User};

const TICK: Duration = Duration::from_millis(200);
const GOODBYE: Duration = Duration::from_millis(300);
/// How long a server gets to answer a goodbye, while everything else goes on.
const FAREWELL: Duration = Duration::from_millis(1500);
const PATIENCE: Duration = Duration::from_secs(10);
/// Bytes that wait for the other process, or for a server over TCP. More packets are dropped, as on any network.
const MOST_WAITING: usize = 4 << 20;
/// Orders that are no packets, which are few. A process that lets these pile up does not read any more.
const MOST_ORDERS: usize = 1 << 18;
/// What one process has under way to the service, so that it never fills the queue of all.
const MOST_SAID: usize = 1 << 20;
/// Messages for the server that a goodbye can have.
const MOST_LAST: usize = 16;
const QUEUE: usize = 1024;
const FULL: Duration = Duration::from_millis(1);
/// What a message costs besides its bytes, so that many small ones count as well.
const COST: usize = 2048;

/// What the other process starts with.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Beginning {
    pub(super) profile: Profile,
    pub(super) secrets: Secrets,
    pub(super) servers: Vec<(SocketAddr, Protocol)>,
    pub(super) local: Option<IpAddr>,
    /// The largest packet of the network that it runs over.
    pub(super) outer: u16,
    pub(super) known: Known,
    /// No other program on this machine speaks `IPsec`.
    pub(super) alone: bool,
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
    orders: Sender<(Order, Place)>,
    packets: Backlog,
    rest: Backlog,
    goodbye: Receiver<Vec<(SocketAddr, Vec<u8>)>>,
    ours: UnixStream,
    _process: Option<Caged>,
}

/// How often a process may say something that makes the service look at the whole: some at once, then two a second.
struct Pace {
    spare: u32,
    counted: Instant,
}

impl Pace {
    const MOST: u32 = 32;
    const EVERY: Duration = Duration::from_millis(500);

    fn new(now: Instant) -> Self {
        Self {
            spare: Self::MOST,
            counted: now,
        }
    }

    /// How long it has to wait before it may say something.
    fn wait(&mut self, now: Instant) -> Duration {
        let passed = now.duration_since(self.counted);
        let more = u32::try_from(passed.as_millis() / Self::EVERY.as_millis()).unwrap_or(u32::MAX);
        if more > 0 {
            self.spare = self.spare.saturating_add(more).min(Self::MOST);
            self.counted = now;
        }
        match self.spare.checked_sub(1) {
            Some(left) => {
                self.spare = left;
                Duration::ZERO
            }
            None => Self::EVERY.saturating_sub(passed),
        }
    }
}

/// This program in the cage, as a process that only has its standard input.
fn caged(theirs: UnixStream) -> io::Result<Caged> {
    let user = User::take()?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["service", "speak", "--user", &user.number().to_string()])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Caged::start(&mut command, user)
}

impl Apart {
    pub(super) fn start(beginning: Beginning, hands: Hands) -> io::Result<Self> {
        let (ours, theirs) = UnixStream::pair()?;
        ours.set_write_timeout(Some(PATIENCE))?;
        let process = caged(theirs)?;
        Self::over(ours, Some(process), beginning, hands)
    }

    /// Talks with the process at the other end of this socket.
    fn over(
        ours: UnixStream,
        process: Option<Caged>,
        beginning: Beginning,
        hands: Hands,
    ) -> io::Result<Self> {
        let (ready, is_ready) = sync_channel::<()>(1);
        let (orders, heard) = channel::<(Order, Place)>();
        let out = ours.try_clone()?;
        threads::spawn("apart-out", move || {
            // Nothing that is worth stealing goes over before the other end has no rights.
            let said = is_ready.recv_timeout(PATIENCE).is_ok()
                && say(beginning, &heard, BufWriter::new(&out)).is_ok();
            if !said {
                // Then the thread below ends as well, and says so.
                let _ = out.shutdown(Shutdown::Both);
            }
        })?;
        let (tell, goodbye) = sync_channel(1);
        let from = BufReader::with_capacity(1 << 17, ours.try_clone()?);
        threads::spawn("apart-in", move || {
            if listen_to(from, &hands, &ready, &tell).is_err() {
                let reason = "the part that speaks with the server stopped".to_owned();
                let (turn, news) = (hands.turn, News::Ended { reason });
                let reply = Reply::Tell(news);
                hands.send(Event::Did {
                    turn,
                    reply,
                    place: None,
                });
            }
        })?;
        Ok(Self {
            orders,
            packets: Backlog::new(MOST_WAITING),
            rest: Backlog::new(MOST_ORDERS),
            goodbye,
            ours,
            _process: process,
        })
    }

    pub(super) fn order(&self, order: Order) {
        let is_packet = matches!(order, Order::Packet(_) | Order::Far { .. });
        let backlog = if is_packet { &self.packets } else { &self.rest };
        match backlog.take(order.cost()) {
            Some(place) => {
                let _ = self.orders.send((order, place));
            }
            None if is_packet => {}
            None => {
                let _ = self.ours.shutdown(Shutdown::Both);
            }
        }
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
    }
}

fn say(
    beginning: Beginning,
    heard: &Receiver<(Order, Place)>,
    mut out: BufWriter<&UnixStream>,
) -> io::Result<()> {
    write_value(&mut out, &beginning)?;
    drop(beginning);
    out.flush()?;
    while let Ok((order, place)) = heard.recv() {
        order.write(&mut out)?;
        drop(place);
        for (order, _place) in heard.try_iter() {
            order.write(&mut out)?;
        }
        out.flush()?;
    }
    Ok(())
}

/// Takes what the other process says, and believes nothing of it. An error when it does not keep to the rules.
fn listen_to(
    mut from: BufReader<UnixStream>,
    hands: &Hands,
    ready: &SyncSender<()>,
    tell: &SyncSender<Vec<(SocketAddr, Vec<u8>)>>,
) -> io::Result<()> {
    if Reply::read(&mut from)? != Reply::Ready {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let _ = ready.send(());
    let backlog = Backlog::new(MOST_SAID);
    let mut rhythm = Pace::new(Instant::now());
    let mut last = Vec::new();
    loop {
        let reply = Reply::read(&mut from)?;
        if !hands.is_alive() {
            match reply {
                Reply::Bye => {
                    let _ = tell.send(last);
                    return Ok(());
                }
                // The service says goodbye and does not look at other things meanwhile.
                Reply::Send { to, data } if last.len() < MOST_LAST => last.push((to, data)),
                _ => {}
            }
            continue;
        }
        if reply.is_heavy() {
            let wait = rhythm.wait(Instant::now());
            if !wait.is_zero() {
                std::thread::sleep(wait);
                let _ = rhythm.wait(Instant::now());
            }
        }
        let place = loop {
            if let Some(place) = backlog.take(reply.cost()) {
                break Some(place);
            }
            if !hands.is_alive() {
                break None;
            }
            std::thread::sleep(FULL);
        };
        let turn = hands.turn;
        hands.send(Event::Did { turn, reply, place });
    }
}

/// The other process: from its first to its last word. It only has its standard input.
pub(crate) fn speak(user: u32) -> anyhow::Result<()> {
    // On macOS the sandbox is around the program from its start, so it starts twice: the second time without rights.
    if nix::unistd::geteuid().is_root() {
        cage::confine(user)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::CommandExt;
            let program = std::env::current_exe()?;
            let error = cage::sandboxed(&program)?
                .args(["service", "speak", "--user", &user.to_string()])
                .exec();
            return Err(error.into());
        }
    }
    anyhow::ensure!(
        nix::unistd::geteuid().as_raw() == user && cage::is_ours(user),
        "this part does not run as another user"
    );
    talk()
}

fn talk() -> anyhow::Result<()> {
    use std::os::fd::AsFd;
    let line = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut from = BufReader::with_capacity(1 << 17, line.try_clone()?);
    let mut out = BufWriter::with_capacity(1 << 17, line);
    Reply::Ready.write(&mut out)?;
    out.flush()?;
    let beginning: Beginning = read_value(&mut from)?;
    #[cfg(feature = "made-up")]
    if let Kind::MadeUp(made_up) = &beginning.profile.kind {
        tunnelrow_lab::hostile::act(&made_up.user, from, out);
        return Ok(());
    }
    let mut adapter = match make(&beginning) {
        Ok(adapter) => adapter,
        Err(reason) => {
            Reply::Tell(News::Ended { reason }).write(&mut out)?;
            return Ok(out.flush()?);
        }
    };
    drop(beginning);
    let (sender, orders) = sync_channel(QUEUE);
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
        let news = about.is_news(&said).then_some(Reply::About(about));
        said = about;
        // Before the news, because an offer is looked at together with the room that is needed. But the reason for an
        // end comes before the end.
        let (first, last) = if about.state == State::Ended {
            (None, news)
        } else {
            (news, None)
        };
        let told = actions.into_iter().filter_map(Reply::from_action);
        for reply in first.into_iter().chain(told).chain(last) {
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
            let (Some((server, _)), Some(local)) = (servers.first(), beginning.local) else {
                return Err("no way to the server".to_owned());
            };
            let device = L2tp::new(
                l2tp.clone(),
                profile.offer.clone(),
                texts.clone(),
                server.ip(),
                local,
                beginning.outer,
                beginning.known.clone(),
            );
            Ok(Box::new(if beginning.alone {
                device
            } else {
                device.beside()
            }))
        }
        _ => Err("this version cannot connect to this kind of VPN".to_owned()),
    }
}

/// A message for a server over TCP, or `None` to hang up.
type Message = Option<(SocketAddr, Vec<u8>, Place)>;

/// A connection over TCP for a protocol whose messages have their length in front.
pub(super) struct Stream {
    messages: Sender<Message>,
    backlog: Backlog,
    count: Arc<AtomicU64>,
    servers: Vec<SocketAddr>,
}

impl Stream {
    pub(super) fn start(hands: Hands, servers: Vec<SocketAddr>) -> io::Result<Self> {
        let hands = Arc::new(hands);
        Self::with(hands, servers, |hands, server| hands.tcp(server, PATIENCE))
    }

    /// Whether this server is reached over TCP. Others of the same VPN can be reached in the other way.
    pub(super) fn serves(&self, server: SocketAddr) -> bool {
        self.servers.contains(&server)
    }

    fn with(
        hands: Arc<Hands>,
        servers: Vec<SocketAddr>,
        connect: impl Fn(&Hands, SocketAddr) -> io::Result<TcpStream> + Send + 'static,
    ) -> io::Result<Self> {
        let (messages, heard) = channel();
        let count = Arc::new(AtomicU64::new(0));
        let line = Line {
            hands,
            count: Arc::clone(&count),
            told: Arc::new(AtomicU64::new(0)),
        };
        threads::spawn("stream", move || carry(&line, &heard, &connect))?;
        let backlog = Backlog::new(MOST_WAITING);
        Ok(Self {
            messages,
            backlog,
            count,
            servers,
        })
    }

    /// Drops it when the server takes nothing any more.
    pub(super) fn send(&self, to: SocketAddr, data: Vec<u8>) {
        if let Some(place) = self.backlog.take(data.len() + COST) {
            let _ = self.messages.send(Some((to, data, place)));
        }
    }

    /// Whether this is the connection of now. The end of an earlier one says nothing.
    pub(super) fn is_now(&self, connection: u64) -> bool {
        self.count.load(Ordering::Relaxed) == connection
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.messages.send(None);
    }
}

/// What the threads of a stream share.
#[derive(Clone)]
struct Line {
    hands: Arc<Hands>,
    /// The number of the connection of now.
    count: Arc<AtomicU64>,
    /// The last one whose end was told.
    told: Arc<AtomicU64>,
}

impl Line {
    fn broken(&self, connection: u64) {
        let is_now = self.count.load(Ordering::Relaxed) == connection;
        if is_now && self.told.swap(connection, Ordering::Relaxed) != connection {
            self.hands.send(Event::Broken {
                turn: self.hands.turn,
                connection,
            });
        }
    }
}

fn carry(
    line: &Line,
    heard: &Receiver<Message>,
    connect: &impl Fn(&Hands, SocketAddr) -> io::Result<TcpStream>,
) {
    let mut open: Option<(SocketAddr, TcpStream)> = None;
    let mut refused: Option<Instant> = None;
    let mut number = 0;
    let hang_up = |open: &mut Option<(SocketAddr, TcpStream)>| {
        if let Some((_, stream)) = open.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    };
    while let Ok(Some((to, data, _place))) = heard.recv() {
        if refused.is_some_and(|at| at.elapsed() < TICK) {
            // What was still meant for the connection that is gone.
            continue;
        }
        let result = (|| {
            if open.as_ref().is_none_or(|(server, _)| *server != to) {
                number += 1;
                line.count.store(number, Ordering::Relaxed);
                hang_up(&mut open);
                let stream = connect(&line.hands, to)?;
                stream.set_write_timeout(Some(PATIENCE))?;
                let (reader, line) = (stream.try_clone()?, line.clone());
                threads::spawn("stream-in", move || {
                    listen(reader, to, &line.hands);
                    line.broken(number);
                })?;
                open = Some((to, stream));
            }
            let length = u16::try_from(data.len()).map_err(io::Error::other)?;
            let (_, stream) = open.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            stream.write_all(&[&length.to_be_bytes()[..], &data].concat())
        })();
        if result.is_err() {
            hang_up(&mut open);
            refused = Some(Instant::now());
            line.broken(number);
        }
    }
    hang_up(&mut open);
}

/// Until the connection ends.
fn listen(mut stream: TcpStream, from: SocketAddr, hands: &Hands) {
    use io::Read;
    let backlog = Backlog::new(MOST_SAID);
    let mut head = [0; 2];
    while hands.is_alive() && stream.read_exact(&mut head).is_ok() {
        let mut data = vec![0; usize::from(u16::from_be_bytes(head))];
        let turn = hands.turn;
        if stream.read_exact(&mut data).is_err() {
            return;
        }
        // What waits here also waits at the server.
        let place = loop {
            if let Some(place) = backlog.take(data.len() + COST) {
                break place;
            }
            if !hands.is_alive() {
                return;
            }
            std::thread::sleep(FULL);
        };
        let came = Event::Came {
            turn,
            from,
            data,
            _place: place,
        };
        if !hands.send(came) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use tunnelrow_core::kind::Purpose;
    use tunnelrow_core::profile::SecretText;

    const SECRET: &str = "nobody may see this";

    /// A VPN with a password, and what plays its process.
    fn pair() -> (Apart, UnixStream, Receiver<Event>) {
        let key = "Q".repeat(43) + "=";
        let file = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 203.0.113.1:1\nAllowedIPs = 0.0.0.0/0\n"
        );
        let read = tunnelrow_core::import::wireguard("a".parse().unwrap(), None, file.as_bytes());
        let text = SecretText::new(SECRET.to_owned());
        let beginning = Beginning {
            profile: read.unwrap().profile,
            secrets: Secrets::Texts([(Purpose::Password, text)].into()),
            servers: Vec::new(),
            local: None,
            outer: 1500,
            known: Known::default(),
            alone: true,
        };
        let (events, asked) = sync_channel(1000);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let patience = Some(Duration::from_millis(300));
        theirs.set_read_timeout(patience).unwrap();
        let apart = Apart::over(ours, None, beginning, Hands::new(1, &events)).unwrap();
        (apart, theirs, asked)
    }

    #[test]
    fn secrets_wait_until_the_process_has_no_rights() {
        for first in [None, Some(Reply::Bye), Some(Reply::Tell(News::Connecting))] {
            let (apart, mut theirs, _asked) = pair();
            apart.order(Order::Renew);
            if let Some(first) = first {
                first.write(&mut theirs).unwrap();
            }
            let mut heard = Vec::new();
            let _ = (&theirs).read_to_end(&mut heard);
            assert!(heard.is_empty(), "{} bytes", heard.len());
        }
        let (_apart, mut theirs, _asked) = pair();
        Reply::Ready.write(&mut theirs).unwrap();
        let beginning: Beginning = read_value(&mut theirs).unwrap();
        let Secrets::Texts(texts) = beginning.secrets else {
            panic!("texts")
        };
        assert_eq!(texts[&Purpose::Password].text(), SECRET);
    }

    #[test]
    fn a_flood_of_news_reaches_the_service_slowly() {
        let began = Instant::now();
        let (_apart, mut theirs, asked) = pair();
        Reply::Ready.write(&mut theirs).unwrap();
        for _ in 0..500 {
            Reply::Tell(News::Connecting).write(&mut theirs).unwrap();
        }
        // As many as may come at once, and a few that had to wait. A slow machine takes longer, and so more may come.
        let most = usize::try_from(Pace::MOST).unwrap();
        for _ in 0..most + 2 {
            asked.recv_timeout(Duration::from_secs(60)).unwrap();
        }
        let took = began.elapsed();
        assert!(took >= Pace::EVERY, "{took:?}");
        let later = asked.try_iter().count();
        let may = began.elapsed().as_millis() / Pace::EVERY.as_millis() + 1;
        assert!(2 + later as u128 <= may, "{later} {may}");
    }

    #[test]
    fn the_end_of_an_earlier_connection_says_nothing() {
        let servers = [(), ()].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let [one, two] = servers
            .each_ref()
            .map(|server| server.local_addr().unwrap());
        let (events, asked) = sync_channel(100);
        let hands = Arc::new(Hands::new(1, &events));
        let stream = Stream::with(hands, vec![one, two], |_, server| {
            TcpStream::connect(server)
        })
        .unwrap();
        let mut held = Vec::new();
        for (server, to) in servers.iter().zip([one, two]) {
            stream.send(to, vec![1, 2, 3]);
            let (mut other, _) = server.accept().unwrap();
            let mut message = [0; 5];
            other.read_exact(&mut message).unwrap();
            assert_eq!(message, [0, 3, 1, 2, 3]);
            held.push(other);
        }
        let wait = Duration::from_millis(300);
        assert!(asked.recv_timeout(wait).is_err());
        assert!(!stream.is_now(1) && stream.is_now(2));
        // The one of now does count, and once.
        held.pop();
        assert!(matches!(
            asked.recv_timeout(wait),
            Ok(Event::Broken {
                turn: 1,
                connection: 2
            })
        ));
        assert!(asked.recv_timeout(wait).is_err());
    }

    #[test]
    fn a_server_that_takes_nothing_costs_little() {
        // Nobody answers the question for a connection, so nothing goes on to the server.
        let (events, _asked) = sync_channel(4);
        let stream = {
            let to = "203.0.113.1:443".parse().unwrap();
            Stream::start(Hands::new(1, &events), vec![to]).unwrap()
        };
        let to = "203.0.113.1:443".parse().unwrap();
        for _ in 0..1000 {
            stream.send(to, vec![0; 60_000]);
        }
        assert!(stream.backlog.take(60_000).is_none());
        assert!((MOST_WAITING - 200_000..=MOST_WAITING).contains(&stream.backlog.used()));
    }

    #[test]
    fn heavy_news_has_a_pace() {
        let start = Instant::now();
        let mut pace = Pace::new(start);
        let (mut now, mut count) = (start, 0);
        while now < start + Duration::from_secs(10) {
            let wait = pace.wait(now);
            if wait.is_zero() {
                count += 1;
            }
            now += wait.max(Duration::from_micros(10));
        }
        assert!((50..=54).contains(&count), "{count}");
    }
}
