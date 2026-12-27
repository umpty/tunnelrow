//! The three layers on top of each other, and starting again when one of them breaks.

use crate::ppp::{self, Login, Ppp};
use crate::tunnel::{self, Tunnel};
use crate::{Fault, Secret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tunnelrow_ipsec::ikev1::{self, Protect, Session};
use tunnelrow_ipsec::{self as ipsec, SHARED, START};

const UDP: u8 = 17;
const PORT: u16 = 1701;
/// The headers of UDP, L2TP with numbers, and PPP.
const INSIDE: usize = 8 + 10 + 4;
const PATIENCE: Duration = Duration::from_secs(45);
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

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
}

pub struct Client {
    config: Config,
    attempt: Option<Attempt>,
    state: State,
    again: Instant,
    pause: Duration,
    check: bool,
    weak: bool,
}

/// What a layer has to say to the one above or below it.
enum Step {
    Ipsec(ipsec::Output),
    Tunnel(tunnel::Event),
    Ppp(ppp::Event),
}

fn datagram(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 8).unwrap_or(u16::MAX);
    let [high, low] = length.to_be_bytes();
    let [one, two] = PORT.to_be_bytes();
    // No checksum: a NAT changes the addresses that it would cover, and ESP checks every byte.
    [&[one, two, one, two, high, low, 0, 0], data].concat()
}

fn content(data: &[u8]) -> Option<&[u8]> {
    let head = data.first_chunk::<8>()?;
    let ours = u16::from_be_bytes([head[2], head[3]]);
    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
    data.get(8..length).filter(|_| ours == PORT)
}

impl Attempt {
    fn new(config: &Config, now: Instant, steps: &mut Vec<Step>) -> Self {
        let mut said = Vec::new();
        let config = ikev1::Config {
            server: config.server,
            local: config.local,
            secret: config.secret.clone(),
            name: config.name.clone(),
            protect: Protect::Transport {
                protocol: UDP,
                port: PORT,
            },
            weak: config.weak,
        };
        let ipsec = Session::new(config, now, &mut said);
        steps.extend(said.into_iter().map(Step::Ipsec));
        Self {
            since: now,
            ipsec,
            tunnel: None,
            ppp: None,
        }
    }

    fn protect(&mut self, data: &[u8], now: Instant, out: &mut Vec<Output>) {
        let mut said = Vec::new();
        self.ipsec.send(UDP, &datagram(data), now, &mut said);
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
            Some(attempt) => attempt.tick(now, &mut steps),
            None if !refused && now >= self.again => {
                self.attempt = Some(Attempt::new(&self.config, now, &mut steps));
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
                        (protocol, content(&data), &mut attempt.tunnel)
                    {
                        up.take(data, now, &mut tunnel);
                    }
                }
                Some(Step::Tunnel(tunnel::Event::Send(data))) => attempt.protect(&data, now, out),
                Some(Step::Tunnel(tunnel::Event::Open)) => {
                    let login = Login {
                        user: self.config.user.clone(),
                        password: self.config.password.clone(),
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
                Some(Step::Ppp(ppp::Event::Up(given))) => {
                    self.weak = attempt.ipsec.weak();
                    self.pause = FIRST_PAUSE;
                    self.state = State::Up(Given {
                        address: given.address,
                        dns: given.dns,
                        mtu: given.most.min(self.config.mtu).max(ppp::SMALLEST),
                    });
                }
                Some(Step::Ppp(ppp::Event::Again)) => {
                    attempt.since = now;
                    self.state = State::Connecting(None);
                }
                Some(
                    Step::Tunnel(tunnel::Event::Down(fault)) | Step::Ppp(ppp::Event::Down(fault)),
                ) => return self.broken(fault, now, out),
                None => match attempt.ipsec.state() {
                    ipsec::State::Down(fault) => return self.broken(fault.into(), now, out),
                    ipsec::State::Up if attempt.tunnel.is_none() => {
                        attempt.tunnel = Some(Tunnel::new(now, &mut tunnel));
                    }
                    _ => return,
                },
            }
            steps.extend(tunnel.into_iter().map(Step::Tunnel));
            steps.extend(ppp.into_iter().map(Step::Ppp));
        }
    }

    fn goodbye(&mut self, now: Instant, out: &mut Vec<Output>) {
        let Some(mut attempt) = self.attempt.take() else {
            return;
        };
        let mut said = Vec::new();
        if let Some(tunnel) = &mut attempt.tunnel {
            tunnel.close(now, &mut said);
        }
        for one in said {
            if let tunnel::Event::Send(data) = one {
                attempt.protect(&data, now, out);
            }
        }
        let mut said = Vec::new();
        attempt.ipsec.close(now, &mut said);
        for one in said {
            if let ipsec::Output::Send { to, data } = one {
                out.push(Output::Send { to, data });
            }
        }
    }

    fn broken(&mut self, fault: Fault, now: Instant, out: &mut Vec<Output>) {
        self.goodbye(now, out);
        self.again = now + self.pause;
        self.pause = (self.pause * 2).min(LONGEST_PAUSE);
        self.state = match &self.state {
            _ if fault.lasts() => State::Refused(fault),
            State::Up(_) | State::Lost(_) => State::Lost(fault),
            _ => State::Connecting(Some(fault)),
        };
    }

    /// Says goodbye, so the server does not keep a place for nobody.
    pub fn close(&mut self, now: Instant, out: &mut Vec<Output>) {
        self.goodbye(now, out);
        self.state = State::Refused(Fault::Ended);
    }
}
