//! The three layers on top of each other, and starting again when one of them breaks.

use crate::ppp::{self, Login, Ppp};
use crate::tunnel::{self, Tunnel};
use crate::{Fault, Secret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tunnelrow_ipsec::ikev1::{self, Protect, Session};
use tunnelrow_ipsec::suite::random;
use tunnelrow_ipsec::{self as ipsec, SHARED, START};

const UDP: u8 = 17;
const PORT: u16 = 1701;
/// How long the server gets to answer on the port that we took. Most take any. The usual one is only for those that do
/// not, because another program here, or the old connection that the server still holds, can have that.
const MOVED: Duration = Duration::from_secs(4);
/// The same on the usual port, before another one is tried again.
const MOVE: Duration = Duration::from_secs(2);
/// The headers of UDP, L2TP with numbers, and PPP.
const INSIDE: usize = 8 + 10 + 4;
const PATIENCE: Duration = Duration::from_secs(45);
/// How long the server gets to confirm that it heard the goodbye.
const GOODBYE: Duration = Duration::from_millis(1000);
/// How much of that is for the end of PPP, and when the rest is said again.
const FIRST_WORD: Duration = Duration::from_millis(250);
const AGAIN: Duration = Duration::from_millis(600);
/// After so many times of silence the secret may be another one now.
const MOST_SECRETS: u32 = 4;
/// A server that connects more often than this in a minute gets a long pause.
const MOST_UPS: u32 = 6;
const MINUTE: Duration = Duration::from_mins(1);
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// Whether the server has to prove that it knows the password. Without that everybody who has the shared secret can ask
/// for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// The user allows a server that never does.
    Any,
    Once,
    /// It did before, so it has to do it every time.
    Again,
}

#[derive(Clone)]
pub struct Config {
    pub server: IpAddr,
    /// The address that this machine has towards the server.
    pub local: IpAddr,
    pub secret: Secret,
    /// How this side calls itself towards the server. Without a name it is the address.
    pub name: Option<String>,
    pub user: String,
    pub password: Secret,
    /// Also takes 3DES and small groups, for a server that knows nothing better.
    pub weak: bool,
    /// It worked before with this secret. Then silence is not the end: a server that starts, or somebody on the way, can
    /// be the reason too.
    pub proven: bool,
    pub proof: Proof,
    /// No other program on this machine speaks `IPsec`. Only then may we use the usual port inside: a server that gets
    /// two connections from there sends the answers for one of them to the other.
    pub alone: bool,
    /// The largest packet inside, see [`Client::overhead`].
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send {
        to: SocketAddr,
        data: Vec<u8>,
    },
    /// A packet came out of the VPN.
    Receive(Vec<u8>),
}

/// What the server handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    pub address: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub mtu: u16,
    /// The server proved that it knows the password. If not, whoever knows the shared secret can pretend to be it.
    pub mutual: bool,
    /// How the server called itself when it proved that it knows the shared secret.
    pub server: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// With what went wrong the last time.
    Connecting(Option<Fault>),
    Up(Given),
    /// It worked, and is tried again.
    Lost(Fault),
    /// Trying again would change nothing.
    Refused(Fault),
}

struct Attempt {
    since: Instant,
    ipsec: Session,
    tunnel: Option<Tunnel>,
    ppp: Option<Ppp>,
    port: u16,
    /// When the tunnel was started, or the keys for another port were asked for.
    started: Instant,
    moved: bool,
    /// Both sides proved who they are.
    agreed: bool,
    /// How long the server may think about keys for our port.
    patience: Duration,
    /// The usual port may be tried.
    alone: bool,
}

pub struct Client {
    config: Config,
    attempt: Option<Attempt>,
    state: State,
    again: Instant,
    pause: Duration,
    check: bool,
    weak: bool,
    leaving: Option<Leaving>,
    usual: Usual,
    /// How often the server fell silent after our proof since it worked.
    secrets: u32,
    /// How often it came up since then.
    ups: (Instant, u32),
}

/// When an attempt starts with the usual port.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Usual {
    Never,
    /// The server refused another one, and maybe because of the port.
    Once,
    /// It worked there after another one did not.
    Always,
}

/// How far a goodbye is.
struct Leaving {
    since: Instant,
    /// The tunnel is told, and told again.
    told: bool,
    again: bool,
}

/// What a layer has to say to the one above or below it.
enum Step {
    Ipsec(ipsec::Output),
    Tunnel(tunnel::Event),
    Ppp(ppp::Event),
}

fn datagram(from: u16, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 8).unwrap_or(u16::MAX);
    let [high, low] = length.to_be_bytes();
    let ([one, two], [three, four]) = (from.to_be_bytes(), PORT.to_be_bytes());
    // No checksum: a NAT changes the addresses that it would cover, and ESP checks every byte.
    [&[one, two, three, four, high, low, 0, 0], data].concat()
}

fn protect(ours: u16) -> Protect {
    Protect::Transport {
        protocol: UDP,
        ours,
        theirs: PORT,
    }
}

fn content(port: u16, data: &[u8]) -> Option<&[u8]> {
    let head = data.first_chunk::<8>()?;
    let theirs = u16::from_be_bytes([head[0], head[1]]);
    let ours = u16::from_be_bytes([head[2], head[3]]);
    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
    data.get(8..length)
        .filter(|_| ours == port && theirs == PORT)
}

/// Those above 49151 belong to nobody.
fn any_port() -> u16 {
    u16::from_be_bytes(*random::<2>()) | 0xc000
}

impl Attempt {
    fn new(config: &Config, usual: bool, now: Instant, steps: &mut Vec<Step>) -> Self {
        let mut said = Vec::new();
        let (alone, weak) = (config.alone, config.weak);
        let port = if alone && usual { PORT } else { any_port() };
        let config = ikev1::Config {
            server: config.server,
            local: config.local,
            secret: config.secret.clone(),
            name: config.name.clone(),
            protect: protect(port),
            weak: config.weak,
        };
        let ipsec = Session::new(config, now, &mut said);
        steps.extend(said.into_iter().map(Step::Ipsec));
        Self {
            since: now,
            ipsec,
            tunnel: None,
            ppp: None,
            port,
            started: now,
            moved: false,
            agreed: false,
            // Finding out by silence that a server only has old ciphers for ESP takes a while.
            patience: if weak { MOVED * 5 } else { MOVED },
            alone,
        }
    }

    /// Goes to the usual port when the server does not take ours, or to another one when it does not answer there.
    fn shift(&mut self, now: Instant, steps: &mut Vec<Step>) {
        if self.ipsec.server().is_some() && !self.agreed {
            (self.agreed, self.started) = (true, now);
        }
        let waited = now.duration_since(self.started);
        let up = self.ipsec.state() == ipsec::State::Up;
        let is_usual = self.port == PORT;
        let port = match &self.tunnel {
            Some(tunnel) if self.moved || !tunnel.unanswered() => return,
            Some(_) if is_usual && waited >= MOVE => any_port(),
            Some(_) if !is_usual && self.alone && waited >= MOVED => PORT,
            None if !is_usual && self.alone && self.agreed && !up && waited >= self.patience => {
                PORT
            }
            _ => return,
        };
        self.moved = true;
        self.port = port;
        self.started = now;
        self.tunnel = None;
        let mut said = Vec::new();
        self.ipsec.protect(protect(port), now, &mut said);
        steps.extend(said.into_iter().map(Step::Ipsec));
    }

    fn protect(&mut self, data: &[u8], now: Instant, out: &mut Vec<Output>) {
        let mut said = Vec::new();
        self.ipsec
            .send(UDP, &datagram(self.port, data), now, &mut said);
        for one in said {
            if let ipsec::Output::Send { to, data } = one {
                out.push(Output::Send { to, data });
            }
        }
    }

    fn tick(&mut self, now: Instant, steps: &mut Vec<Step>) {
        let mut said = Vec::new();
        self.ipsec.tick(now, &mut said);
        steps.extend(said.into_iter().map(Step::Ipsec));
        let mut said = Vec::new();
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.tick(now, &mut said);
        }
        steps.extend(said.into_iter().map(Step::Tunnel));
        let mut said = Vec::new();
        if let Some(ppp) = &mut self.ppp {
            ppp.tick(now, &mut said);
        }
        steps.extend(said.into_iter().map(Step::Ppp));
    }
}

impl Client {
    pub fn new(config: Config, now: Instant) -> Self {
        Self {
            config,
            attempt: None,
            state: State::Connecting(None),
            again: now,
            pause: FIRST_PAUSE,
            check: false,
            weak: false,
            leaving: None,
            usual: Usual::Never,
            secrets: 0,
            ups: (now, 0),
        }
    }

    /// The most bytes that are added to a packet, without the headers of IP and UDP around it.
    pub fn overhead(weak: bool) -> u16 {
        u16::try_from(Session::overhead(weak) + INSIDE).unwrap_or(u16::MAX)
    }

    pub fn servers(&self) -> [SocketAddr; 2] {
        [START, SHARED].map(|port| SocketAddr::new(self.config.server, port))
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// True when the server only knew ciphers that can be broken.
    pub fn weak(&self) -> bool {
        self.weak
    }

    /// True when the secret that worked may be another one now. It is still tried.
    pub fn doubts_secret(&self) -> bool {
        self.secrets >= MOST_SECRETS
    }

    /// True once the server proved that it knows the password.
    pub fn mutual(&self) -> bool {
        self.config.proof == Proof::Again
    }

    /// The ciphers that are in use, in words.
    pub fn ciphers(&self) -> Option<String> {
        self.attempt.as_ref()?.ipsec.ciphers()
    }

    /// When keys were last agreed on.
    pub fn agreed(&self) -> Option<Instant> {
        self.attempt.as_ref()?.ipsec.agreed()
    }

    /// Takes a packet for the VPN. Before the connection stands it is dropped.
    pub fn send(&mut self, packet: &[u8], now: Instant, out: &mut Vec<Output>) {
        let Some(attempt) = &mut self.attempt else {
            return;
        };
        let frame = attempt.ppp.as_ref().and_then(|ppp| ppp.packet(packet));
        let tunnel = attempt.tunnel.as_mut();
        if let Some(data) = tunnel.and_then(|tunnel| tunnel.frame(&frame?)) {
            attempt.protect(&data, now, out);
        }
    }

    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant, out: &mut Vec<Output>) {
        if let Some(attempt) = &mut self.attempt {
            let mut said = Vec::new();
            attempt.ipsec.receive(data, from, now, &mut said);
            self.work(said.into_iter().map(Step::Ipsec).collect(), now, out);
        }
    }

    /// Called a few times a second.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        let mut steps = Vec::new();
        if std::mem::take(&mut self.check) {
            self.look(now, &mut steps);
        }
        let refused = matches!(self.state, State::Refused(_));
        match &mut self.attempt {
            Some(attempt) => {
                attempt.tick(now, &mut steps);
                attempt.shift(now, &mut steps);
            }
            None if !refused && now >= self.again => {
                let usual = self.usual != Usual::Never;
                if self.usual == Usual::Once {
                    self.usual = Usual::Never;
                }
                self.attempt = Some(Attempt::new(&self.config, usual, now, &mut steps));
            }
            None => {}
        }
        self.work(steps, now, out);
        let late = self
            .attempt
            .as_ref()
            .is_some_and(|attempt| now.duration_since(attempt.since) > PATIENCE);
        if late && !matches!(self.state, State::Up(_)) {
            self.broken(Fault::Silent, now, out);
        }
    }

    /// The machine slept or something else is new: finds out soon whether the connection still stands.
    pub fn renew(&mut self) {
        self.check = true;
    }

    /// Whether we may use the usual port, see [`Config::alone`]. A connection that has it keeps it. Either way it is
    /// looked at whether it still stands, and one that waits does not wait any longer.
    pub fn set_alone(&mut self, alone: bool) {
        self.check |= self.config.alone != alone;
        self.config.alone = alone;
        if let Some(attempt) = &mut self.attempt {
            attempt.alone = alone;
        }
    }

    /// True when it is connected through the usual port.
    pub fn is_usual(&self) -> bool {
        let is_usual = |attempt: &Attempt| attempt.port == PORT;
        matches!(self.state, State::Up(_)) && self.attempt.as_ref().is_some_and(is_usual)
    }

    fn look(&mut self, now: Instant, steps: &mut Vec<Step>) {
        if let State::Refused(fault) = &self.state {
            self.state = State::Connecting(Some(fault.clone()));
        }
        self.again = now;
        self.pause = FIRST_PAUSE;
        if let Some(attempt) = &mut self.attempt {
            let mut said = Vec::new();
            attempt.ipsec.renew(now, &mut said);
            steps.extend(said.into_iter().map(Step::Ipsec));
            let mut said = Vec::new();
            if let Some(tunnel) = &mut attempt.tunnel {
                tunnel.probe(now, &mut said);
            }
            steps.extend(said.into_iter().map(Step::Tunnel));
        }
    }

    /// Lets every layer answer what the others said, until nobody has anything to say.
    fn work(&mut self, steps: Vec<Step>, now: Instant, out: &mut Vec<Output>) {
        let mut steps = std::collections::VecDeque::from(steps);
        loop {
            let Some(attempt) = &mut self.attempt else {
                return;
            };
            let (mut tunnel, mut ppp) = (Vec::new(), Vec::new());
            match steps.pop_front() {
                Some(Step::Ipsec(ipsec::Output::Send { to, data })) => {
                    out.push(Output::Send { to, data });
                }
                Some(Step::Ipsec(ipsec::Output::Receive { protocol, data })) => {
                    if let (UDP, Some(data), Some(up)) =
                        (protocol, content(attempt.port, &data), &mut attempt.tunnel)
                    {
                        up.take(data, now, &mut tunnel);
                    }
                }
                Some(Step::Tunnel(tunnel::Event::Send(data))) => attempt.protect(&data, now, out),
                Some(Step::Tunnel(tunnel::Event::Open)) => {
                    let login = Login {
                        user: self.config.user.clone(),
                        password: self.config.password.clone(),
                        proof: self.config.proof,
                    };
                    attempt.ppp = Some(Ppp::new(login, self.config.mtu, now, &mut ppp));
                }
                Some(Step::Tunnel(tunnel::Event::Frame(data))) => {
                    if let Some(up) = &mut attempt.ppp {
                        up.take(&data, now, &mut ppp);
                    }
                }
                Some(Step::Ppp(ppp::Event::Send(data))) => {
                    if let Some(data) = attempt.tunnel.as_mut().and_then(|down| down.frame(&data)) {
                        attempt.protect(&data, now, out);
                    }
                }
                Some(Step::Ppp(ppp::Event::Packet(data))) => out.push(Output::Receive(data)),
                Some(Step::Ppp(ppp::Event::Up(given))) if self.leaving.is_none() => {
                    if now.duration_since(self.ups.0) >= MINUTE {
                        self.ups = (now, 0);
                    }
                    self.ups.1 += 1;
                    if self.ups.1 > MOST_UPS {
                        self.ups = (now, 0);
                        self.pause = LONGEST_PAUSE;
                        return self.broken(Fault::Restless, now, out);
                    }
                    self.config.proven = true;
                    self.usual = if attempt.port == PORT {
                        Usual::Always
                    } else {
                        Usual::Never
                    };
                    self.secrets = 0;
                    self.weak = attempt.ipsec.weak();
                    self.pause = FIRST_PAUSE;
                    self.state = State::Up(Given {
                        address: given.address,
                        dns: given.dns,
                        mtu: given.most.min(self.config.mtu).max(ppp::SMALLEST),
                        mutual: given.mutual,
                        server: attempt.ipsec.server().unwrap_or_default().to_owned(),
                    });
                }
                Some(Step::Ppp(ppp::Event::Up(_))) => {}
                Some(Step::Ppp(ppp::Event::Proved)) => self.config.proof = Proof::Again,
                Some(Step::Ppp(ppp::Event::Again)) => {
                    attempt.since = now;
                    self.state = State::Connecting(None);
                }
                Some(Step::Tunnel(tunnel::Event::Down(_)) | Step::Ppp(ppp::Event::Down(_)))
                    if self.leaving.is_some() => {}
                Some(Step::Tunnel(tunnel::Event::Down(fault))) => {
                    let hidden = attempt.ppp.as_ref().and_then(Ppp::hidden_fault);
                    return self.broken(hidden.unwrap_or(fault), now, out);
                }
                Some(Step::Ppp(ppp::Event::Down(fault))) => return self.broken(fault, now, out),
                None => match attempt.ipsec.state() {
                    // Not every server takes our port, which says nothing about the secret or the ciphers.
                    ipsec::State::Down(fault)
                        if attempt.port != PORT
                            && attempt.tunnel.is_none()
                            && attempt.ipsec.server().is_some() =>
                    {
                        return self.not_ours(&fault, now, out);
                    }
                    ipsec::State::Down(fault) => return self.broken(fault.into(), now, out),
                    ipsec::State::Up if attempt.tunnel.is_none() => {
                        attempt.started = now;
                        attempt.tunnel = Some(Tunnel::new(now, &mut tunnel));
                    }
                    _ => return,
                },
            }
            steps.extend(tunnel.into_iter().map(Step::Tunnel));
            steps.extend(ppp.into_iter().map(Step::Ppp));
        }
    }

    /// The server does not take our port: goes on with the usual one at once, when nobody else here can have that.
    fn not_ours(&mut self, fault: &ipsec::Fault, now: Instant, out: &mut Vec<Output>) {
        if !self.config.alone {
            let fault = match fault {
                ipsec::Fault::Ciphers => Fault::CiphersOrTaken,
                _ => Fault::Taken,
            };
            self.broken(fault, now, out);
        } else if self.attempt.as_ref().is_some_and(|attempt| attempt.moved) {
            self.broken(Fault::Silent, now, out);
        } else {
            self.usual = Usual::Once;
            self.goodbye(now, out);
            self.again = now;
        }
    }

    /// Ends PPP.
    fn end_link(attempt: &mut Attempt, now: Instant, out: &mut Vec<Output>) {
        let mut said = Vec::new();
        if let Some(ppp) = &mut attempt.ppp {
            ppp.close(&mut said);
        }
        for one in said {
            if let ppp::Event::Send(data) = one
                && let Some(data) = attempt.tunnel.as_mut().and_then(|down| down.frame(&data))
            {
                attempt.protect(&data, now, out);
            }
        }
    }

    /// Ends the call and the tunnel, or says that again. The keys are still needed for the answer.
    fn end_tunnel(attempt: &mut Attempt, again: bool, now: Instant, out: &mut Vec<Output>) {
        let mut said = Vec::new();
        if let Some(tunnel) = &mut attempt.tunnel {
            if again {
                tunnel.insist(&mut said);
            } else {
                tunnel.close(now, &mut said);
            }
        }
        for one in said {
            if let tunnel::Event::Send(data) = one {
                attempt.protect(&data, now, out);
            }
        }
    }

    fn forget(attempt: &mut Attempt, now: Instant, out: &mut Vec<Output>) {
        let mut said = Vec::new();
        attempt.ipsec.close(now, &mut said);
        for one in said {
            if let ipsec::Output::Send { to, data } = one {
                // Nobody confirms this, so it is said twice.
                out.push(Output::Send {
                    to,
                    data: data.clone(),
                });
                out.push(Output::Send { to, data });
            }
        }
    }

    fn goodbye(&mut self, now: Instant, out: &mut Vec<Output>) {
        if let Some(mut attempt) = self.attempt.take() {
            Self::end_link(&mut attempt, now, out);
            Self::end_tunnel(&mut attempt, false, now, out);
            Self::forget(&mut attempt, now, out);
        }
    }

    fn broken(&mut self, fault: Fault, now: Instant, out: &mut Vec<Output>) {
        if self.leaving.is_some() {
            return;
        }
        self.goodbye(now, out);
        self.again = now + self.pause;
        self.pause = (self.pause * 2).min(LONGEST_PAUSE);
        let lasts = match &fault {
            Fault::Ipsec(ipsec::Fault::Secret) => {
                self.secrets += 1;
                !self.config.proven
            }
            fault => fault.lasts(),
        };
        self.state = match &self.state {
            _ if lasts => State::Refused(fault),
            State::Up(_) | State::Lost(_) => State::Lost(fault),
            _ => State::Connecting(Some(fault)),
        };
    }

    /// Starts to say goodbye, so the server does not keep a place for nobody. It goes on in [`Client::leave`].
    pub fn close(&mut self, now: Instant, out: &mut Vec<Output>) {
        if let Some(attempt) = &mut self.attempt {
            Self::end_link(attempt, now, out);
        }
        self.state = State::Refused(ipsec::Fault::Closed.into());
        self.leaving = Some(Leaving {
            since: now,
            told: false,
            again: false,
        });
    }

    /// The end of a goodbye, one layer after the other, so that the server frees the place at once: PPP, then the call and
    /// the tunnel, and the keys once the server confirmed the rest, because its answer needs them. True when there is
    /// nothing left to do. What arrives meanwhile has to go to [`Client::receive`].
    pub fn leave(&mut self, now: Instant, out: &mut Vec<Output>) -> bool {
        let (Some(attempt), Some(leaving)) = (&mut self.attempt, &mut self.leaving) else {
            return true;
        };
        let waited = now.duration_since(leaving.since);
        if !leaving.told {
            if waited < FIRST_WORD && attempt.ppp.as_ref().is_some_and(|ppp| !ppp.is_gone()) {
                return false;
            }
            leaving.told = true;
            Self::end_tunnel(attempt, false, now, out);
        }
        let heard = attempt.tunnel.as_ref().is_none_or(Tunnel::heard_all);
        if !heard && waited < GOODBYE {
            if waited >= AGAIN && !leaving.again {
                leaving.again = true;
                Self::end_tunnel(attempt, true, now, out);
            }
            return false;
        }
        Self::forget(attempt, now, out);
        self.attempt = None;
        true
    }
}
