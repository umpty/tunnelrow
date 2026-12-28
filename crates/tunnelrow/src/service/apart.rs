//! Adapters in a process of their own. It runs as a user without rights, so a mistake in reading what a hostile
//! server says is not a mistake with the rights of root.

use super::drivers::Hands;
use super::{Event, SocketAddr, threads};
use crate::backlog::{Backlog, Place};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::Adapter;
use tunnelrow_core::apart::{About, Order, Reply, read_value, write_value};
use tunnelrow_core::kind::{News, Outside};
#[cfg(feature = "made-up")]
use tunnelrow_core::profile::Kind;
use tunnelrow_core::profile::{Profile, Secrets};
use tunnelrow_system::cage::{self, Caged, Needs, User};

const TICK: Duration = Duration::from_millis(200);
const GOODBYE: Duration = Duration::from_millis(300);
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
    pub(super) servers: Vec<SocketAddr>,
    pub(super) local: Option<IpAddr>,
}

/// The process of one VPN.
pub(super) struct Apart {
    orders: Sender<(Order, Place)>,
    packets: Backlog,
    rest: Backlog,
    goodbye: Receiver<Vec<(SocketAddr, Vec<u8>)>>,
    ours: UnixStream,
    _process: Caged,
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
        cage::confine(user, Needs::Nothing)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::CommandExt;
            let program = std::env::current_exe()?;
            let error = cage::sandboxed(&program, Needs::Nothing)?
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
    loop {
        let first = match orders.recv_timeout(TICK.saturating_sub(ticked.elapsed())) {
            Ok(order) => Some(order),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let mut actions = Vec::new();
        let mut going = true;
        for order in first.into_iter().chain(orders.try_iter().take(64)) {
            going &= order.act(adapter.as_mut(), Instant::now(), &mut actions);
        }
        if going && ticked.elapsed() >= TICK {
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

/// The one place that names the adapters for this process. There is none so far.
fn make(beginning: &Beginning) -> Result<Box<dyn Adapter>, String> {
    let kind = beginning.profile.kind.name();
    Err(format!("this version cannot connect to {kind}"))
}

/// A message for a server over TCP, or `None` to hang up.
type Message = Option<(SocketAddr, Vec<u8>, Place)>;

/// A connection over TCP for a protocol whose messages have their length in front.
pub(super) struct Stream {
    messages: Sender<Message>,
    backlog: Backlog,
}

impl Stream {
    pub(super) fn start(hands: Hands) -> io::Result<Self> {
        let (messages, heard) = channel();
        threads::spawn("stream", move || carry(&Arc::new(hands), &heard))?;
        let backlog = Backlog::new(MOST_WAITING);
        Ok(Self { messages, backlog })
    }

    /// Drops it when the server takes nothing any more.
    pub(super) fn send(&self, to: SocketAddr, data: Vec<u8>) {
        if let Some(place) = self.backlog.take(data.len() + COST) {
            let _ = self.messages.send(Some((to, data, place)));
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.messages.send(None);
    }
}

fn carry(hands: &Arc<Hands>, heard: &Receiver<Message>) {
    let mut open: Option<(SocketAddr, TcpStream)> = None;
    let mut refused: Option<Instant> = None;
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
    let backlog = Backlog::new(MOST_SAID);
    let mut head = [0; 2];
    while hands.is_alive() && stream.read_exact(&mut head).is_ok() {
        let mut data = vec![0; usize::from(u16::from_be_bytes(head))];
        let turn = hands.turn;
        if stream.read_exact(&mut data).is_err() {
            break;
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
            break;
        }
    }
    broken(hands);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_takes_nothing_costs_little() {
        // Nobody answers the question for a connection, so nothing goes on to the server.
        let (events, _asked) = sync_channel(4);
        let stream = Stream::start(Hands::new(1, &events)).unwrap();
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
