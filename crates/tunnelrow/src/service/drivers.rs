//! The VPNs whose protocol runs outside the router: which driver each has, and what passes between them.

use super::apart::{Apart as Process, Beginning, Leaving, Stream};
use super::{
    Arc, AtomicBool, DNS_PORT, Event, Id, Instant, IpAddr, Kind, Name, Ordering, Out as Way,
    Secrets, Service, SocketAddr, State, SyncSender, WireGuard, socket, threads, wireguard_index,
};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::sync::mpsc::{RecvTimeoutError, TrySendError, sync_channel};
use std::time::Duration;
use tunnelrow_client::places;
use tunnelrow_core::adapter::{Action, Adapter};
use tunnelrow_core::apart::{About, Apart, Order, Reply};
use tunnelrow_core::kind::{
    Answer, Driver, Known, News, Outside, Protocol, Purpose, Question, Remote, Server, Start,
    Teller,
};
use tunnelrow_core::plan::private;
use tunnelrow_core::profile::{Offer, Profile};
use tunnelrow_core::text::Domain;
use tunnelrow_openconnect::OpenConnect;

const FULL: Duration = Duration::from_millis(1);
const PATIENCE: Duration = Duration::from_millis(100);
/// Servers besides those of the profile, for one that sends on to another.
const MOST_OTHERS: usize = 2;
/// Who speaks the protocol of a VPN.
pub(super) enum Speaker {
    /// The router itself. For protocols that are only datagrams to servers, which also run through another VPN.
    Adapter(Box<dyn Adapter>),
    Driver(Box<dyn Driver>),
    /// An adapter like the first, in a process without rights. For everything that is not `WireGuard`.
    Apart {
        secrets: Secrets,
    },
}

/// The hands of one start of a driver. They let go when `alive` is false, so the loop never waits for a driver
/// that waits for the loop.
pub(super) struct Hands {
    pub(super) turn: u64,
    alive: Arc<AtomicBool>,
    events: SyncSender<Event>,
}

impl Hands {
    #[cfg(test)]
    pub(super) fn new(turn: u64, events: &SyncSender<Event>) -> Self {
        Self {
            turn,
            alive: Arc::new(AtomicBool::new(true)),
            events: events.clone(),
        }
    }

    pub(super) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub(super) fn send(&self, mut event: Event) -> bool {
        while self.alive.load(Ordering::Relaxed) {
            match self.events.try_send(event) {
                Ok(()) => return true,
                Err(TrySendError::Full(back)) => event = back,
                Err(TrySendError::Disconnected(_)) => return false,
            }
            std::thread::sleep(FULL);
        }
        false
    }

    fn way(&self, server: Option<Server>) -> io::Result<Way> {
        let gone = || io::Error::from(io::ErrorKind::ConnectionAborted);
        let (reply, answer) = sync_channel(1);
        let sent = self.send(Event::Open {
            turn: self.turn,
            server,
            reply,
        });
        while sent && self.alive.load(Ordering::Relaxed) {
            match answer.recv_timeout(PATIENCE) {
                Ok(way) if way.is_closed() => {
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
                Ok(way) => return Ok(way),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
        }
        Err(gone())
    }
}

impl Outside for Hands {
    fn udp(&self, server: SocketAddr) -> io::Result<UdpSocket> {
        let protocol = Protocol::Udp;
        let address = server;
        let way = self.way(Some(Server { address, protocol }))?;
        way.toward(server)
    }

    fn tcp(&self, server: SocketAddr, patience: Duration) -> io::Result<TcpStream> {
        let protocol = Protocol::Tcp;
        let address = server;
        let way = self.way(Some(Server { address, protocol }))?;
        if way.inside {
            return socket::connect_inward(server, &way.interface, patience);
        }
        socket::connect(server, &way.interface, patience)
    }

    fn later(&self, server: SocketAddr) -> io::Result<OwnedFd> {
        let protocol = Protocol::Tcp;
        let address = server;
        let way = self.way(Some(Server { address, protocol }))?;
        if way.inside {
            return Err(io::ErrorKind::Unsupported.into());
        }
        socket::prepare(server, &way.interface)
    }

    fn sending(&self, purpose: Purpose) -> io::Result<()> {
        let (reply, answer) = sync_channel(1);
        let turn = self.turn;
        let mut waits = self.send(Event::Sending {
            turn,
            purpose,
            reply,
        });
        while waits && self.is_alive() {
            match answer.recv_timeout(PATIENCE) {
                Ok(()) => return Ok(()),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => waits = false,
            }
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }

    fn look_up(&self, name: &Domain) -> io::Result<Vec<IpAddr>> {
        let way = self.way(None)?;
        threads::ask_outside(name, &way).map_err(io::Error::other)
    }
}

/// Whether a driver may have a way out to this server. Each is a hole in the guard, and the address can come from a
/// server that means harm.
fn may_open(known: &[Option<SocketAddr>], opened: &BTreeSet<Server>, server: Server) -> bool {
    let ip = server.address.ip();
    let of_profile = |ip: IpAddr| known.iter().flatten().any(|known| known.ip() == ip);
    if of_profile(ip) || opened.iter().any(|open| open.address.ip() == ip) {
        return opened.len() < known.len() + 2 * MOST_OTHERS + 4;
    }
    let others: BTreeSet<IpAddr> = opened
        .iter()
        .map(|open| open.address.ip())
        .filter(|ip| !of_profile(*ip))
        .collect();
    let is_public = !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && !private(&IpNet::from(ip));
    // Nobody asks the DNS of somebody else in the open.
    is_public && !matches!(server.address.port(), 53 | 853) && others.len() < MOST_OTHERS
}

impl Service {
    /// The one place that names who speaks which kind.
    pub(super) fn speaker(
        &mut self,
        name: &Name,
        kind: &Kind,
        servers: &[SocketAddr],
    ) -> Result<Speaker, String> {
        let secrets = self.secrets(name);
        match (kind, secrets) {
            (
                Kind::WireGuard(wireguard),
                Some(Secrets::WireGuard {
                    private_key,
                    shared_keys,
                }),
            ) => {
                let index = wireguard_index(&mut self.index);
                Ok(Speaker::Adapter(Box::new(WireGuard::new(
                    wireguard,
                    &private_key,
                    &shared_keys,
                    servers,
                    index,
                ))))
            }
            (Kind::OpenVpn(_), Some(secrets @ Secrets::Texts(_))) => Ok(Speaker::Apart { secrets }),
            (Kind::L2tp(_), secrets) => Ok(Speaker::Apart {
                secrets: secrets.unwrap_or_else(|| Secrets::Texts(BTreeMap::new())),
            }),
            (Kind::FortiGate(_), _) => {
                let program = places::openconnect().ok_or(
                    "the program tunnelrow-openconnect is not there. It belongs next to tunnelrow",
                )?;
                let name = name.clone();
                Ok(Speaker::Driver(Box::new(OpenConnect::new(
                    program,
                    move |line| threads::log(&format!("{name}: {line}")),
                ))))
            }
            (Kind::WireGuard(_) | Kind::OpenVpn(_), _) => {
                Err("its keys are gone. Import it again".to_owned())
            }
            #[cfg(feature = "made-up")]
            (Kind::MadeUp(made_up), Some(secrets)) if made_up.user.starts_with("hostile") => {
                Ok(Speaker::Apart { secrets })
            }
            #[cfg(feature = "made-up")]
            (Kind::MadeUp(_), _) => Ok(Speaker::Driver(Box::new(tunnelrow_lab::made_up::MadeUp))),
            #[allow(
                unreachable_patterns,
                clippy::allow_attributes,
                reason = "a build of all crates knows a kind for tests that this program does not have"
            )]
            _ => Err("this version cannot connect to this kind of VPN".to_owned()),
        }
    }

    /// What was kept, and the texts that worked since it was switched on.
    fn secrets(&self, name: &Name) -> Option<Secrets> {
        let mut secrets = self.store.secrets(name).cloned();
        if let (Some(Secrets::Texts(texts)), Some(node)) = (&mut secrets, self.nodes.get(name)) {
            texts.extend(node.session.clone());
        }
        secrets
    }

    /// The address that a VPN sends from to its server.
    pub(super) fn local(&self, server: SocketAddr, via: Option<&Name>) -> Option<IpAddr> {
        if let Some(via) = via {
            return self.store.offer(via)?.address(server.is_ipv6());
        }
        let socket = socket::outside(server, self.link.interface.as_ref()?).ok()?;
        // This sends nothing. It only makes the system choose.
        socket.connect(server).ok()?;
        Some(socket.local_addr().ok()?.ip())
    }

    /// What a VPN says that is switched off already. True when it was one of these.
    fn leaving(&mut self, turn: u64, reply: &Reply) -> bool {
        let Some(at) = self.leaving.iter().position(|one| one.turn == turn) else {
            return false;
        };
        match reply {
            Reply::Send { to, data } => self.leaving[at].send(*to, data),
            Reply::Bye | Reply::Tell(News::Ended { .. }) => self.gone(|one| one.turn == turn),
            _ => {}
        }
        true
    }

    /// Lets go of those that said goodbye, and closes the firewall for their servers.
    pub(super) fn gone(&mut self, gone: impl Fn(&Leaving) -> bool) {
        let before = self.leaving.len();
        self.leaving.retain(|one| !gone(one));
        let holds = !self.nodes.is_empty() || self.guarded;
        if self.leaving.len() < before && holds && !self.stopping {
            self.report(Self::arrange);
        }
    }

    pub(super) fn close(&mut self, name: &Name) {
        if let Some(leaving) = self.nodes.get_mut(name).and_then(Leaving::new) {
            let id = leaving.id;
            self.leaving.push(leaving);
            self.engine.close(id, Instant::now(), &mut Vec::new());
            return;
        }
        let (mut output, now) = (Vec::new(), Instant::now());
        let Some((node, id)) = self.nodes.get(name).and_then(|node| Some((node, node.id?))) else {
            return;
        };
        if let Some(apart) = &node.apart {
            node.alive.store(false, Ordering::Relaxed);
            for (to, data) in apart.close() {
                self.engine
                    .perform(id, Action::Send { to, data }, now, &mut output);
            }
        }
        self.engine.close(id, now, &mut output);
        self.send(output);
    }

    /// Starts the process of an adapter.
    pub(super) fn part(
        &mut self,
        name: &Name,
        mut beginning: Beginning,
        via: Option<Id>,
    ) -> Result<(), String> {
        if via.is_some() {
            let udp = |(_, protocol): &(SocketAddr, Protocol)| *protocol != Protocol::Tcp;
            beginning.servers.retain(udp);
            if beginning.servers.is_empty() && self.has_servers(name) {
                return Err("a VPN over TCP cannot run through another one yet".to_owned());
            }
        }
        let (tcp, udp): (Vec<_>, Vec<_>) = beginning
            .servers
            .iter()
            .partition(|(_, protocol)| *protocol == Protocol::Tcp);
        let bare = |servers: Vec<(SocketAddr, Protocol)>| -> Vec<SocketAddr> {
            servers.into_iter().map(|(server, _)| server).collect()
        };
        let (tcp, udp) = (bare(tcp), bare(udp));
        let failed = |error: io::Error| {
            format!("the part that speaks with the server does not start: {error}")
        };
        let adapter = Apart::new(bare(beginning.servers.clone()), Instant::now());
        self.connect(name, &udp, via, Box::new(adapter))?;
        self.turn += 1;
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        node.turn = self.turn;
        let hands = || Hands {
            turn: node.turn,
            alive: Arc::clone(&node.alive),
            events: self.events.clone(),
        };
        let stream = (!tcp.is_empty())
            .then(|| Stream::start(hands(), tcp))
            .transpose()
            .map_err(failed)?;
        let apart = Process::start(beginning, hands()).map_err(failed)?;
        (node.stream, node.apart) = (stream, Some(apart));
        Ok(())
    }

    fn has_servers(&self, name: &Name) -> bool {
        let profile = self.store.profile(name);
        profile.is_some_and(|profile| !profile.kind.servers().is_empty())
    }

    /// Takes what the process of an adapter says.
    pub(super) fn did(&mut self, turn: u64, reply: Reply) {
        if self.leaving(turn, &reply) {
            return;
        }
        let now = Instant::now();
        let found = self
            .nodes
            .iter()
            .find(|(_, node)| node.apart.is_some() && node.turn == turn);
        let Some((name, id)) = found.and_then(|(name, node)| Some((name.clone(), node.id?))) else {
            return;
        };
        let mut output = Vec::new();
        match reply {
            Reply::Send { to, data } => {
                self.engine
                    .perform(id, Action::Send { to, data }, now, &mut output);
            }
            Reply::Receive(packet) => self.engine.handed(id, packet, now, &mut output),
            Reply::Tell(News::Packet(_)) | Reply::Ready | Reply::Bye => {}
            Reply::Tell(news) => self.heard(&name, news),
            // One that only says this would keep running, and nobody could start it again.
            Reply::About(About {
                state: State::Ended,
                ..
            }) => self.end(
                &name,
                "the part that speaks with the server says that it is over",
            ),
            Reply::About(about) => {
                self.engine.learn(id, about, now);
                self.look();
            }
        }
        self.send(output);
    }

    pub(super) fn apart(&self, turn: u64) -> Option<(Id, &Process)> {
        let node = self
            .nodes
            .values()
            .find(|node| node.turn == turn && node.apart.is_some())?;
        Some((node.id?, node.apart.as_ref()?))
    }

    /// Starts a VPN that has a driver.
    pub(super) fn launch(
        &mut self,
        name: &Name,
        driver: &dyn Driver,
        profile: Profile,
        servers: Vec<SocketAddr>,
    ) -> Result<(), String> {
        let secrets = self.secrets(name);
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        let via = node.via.clone();
        if via.is_none() && self.link.interface.is_none() {
            return Err("this machine has no network".to_owned());
        }
        let outer = via.as_ref().and_then(|via| self.nodes.get(via)?.id);
        let outer = outer.and_then(|id| self.engine.mtu(id));
        let mtu = if via.is_some() {
            outer.ok_or("the VPN before it is not there")?
        } else {
            self.link.mtu
        };
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        let offer = self.store.offer(name).cloned().unwrap_or_default();
        let id = self
            .engine
            .add(Box::new(Remote::default()), offer, None, mtu)
            .map_err(|error| error.to_string())?;
        self.turn += 1;
        node.let_go();
        node.id = Some(id);
        node.turn = self.turn;
        node.problem = None;
        node.alive = Arc::new(AtomicBool::new(true));
        let hands = |node: &super::Node| Hands {
            turn: node.turn,
            alive: Arc::clone(&node.alive),
            events: self.events.clone(),
        };
        let teller = hands(node);
        let turn = node.turn;
        let start = Start {
            profile,
            secrets,
            known: self.store.known(name),
            servers,
            mtu,
            hidden: via.is_some(),
            outside: Arc::new(hands(node)),
            news: Teller::new(move |news| teller.send(Event::News { turn, news })),
        };
        match driver.start(start) {
            Ok(running) => node.running = Some(running),
            Err(reason) => self.end(name, &reason),
        }
        Ok(())
    }

    pub(super) fn turned(&self, turn: u64) -> Option<Name> {
        self.nodes
            .iter()
            .find(|(_, node)| node.turn == turn && (node.running.is_some() || node.apart.is_some()))
            .map(|(name, _)| name.clone())
    }

    /// Lets the firewall and the routes know a server before a driver talks to it.
    pub(super) fn open(&mut self, turn: u64, server: Option<Server>, reply: &SyncSender<Way>) {
        let Some(name) = self.turned(turn) else {
            return;
        };
        let via = self.nodes.get(&name).and_then(|node| node.via.clone());
        let way = self.way(via.as_ref());
        if !way.inside
            && let Some(node) = self.nodes.get_mut(&name)
            && node.asking != server.is_none()
        {
            // Its own question for the DNS may only leave while it has one.
            node.asking = server.is_none();
            self.report(Self::arrange);
        }
        // To look up a name behind another VPN, its DNS servers have to be led there too. They are no hole in the guard,
        // and still no more than others may be opened.
        if way.inside && server.is_none() {
            for address in way.resolvers.iter().take(MOST_OTHERS) {
                let server = Server {
                    address: SocketAddr::new(*address, DNS_PORT),
                    protocol: Protocol::Udp,
                };
                if let Some(node) = self.nodes.get_mut(&name)
                    && node.opened.insert(server)
                    && let Err(problem) = self.arrange()
                {
                    self.log(&problem);
                    return;
                }
            }
        }
        if let (Some(server), Some(node)) = (server, self.nodes.get_mut(&name)) {
            if !may_open(&node.servers, &node.opened, server) {
                // Without an answer the driver hears that it may not.
                return;
            }
            if node.opened.insert(server)
                && let Err(problem) = self.arrange()
            {
                self.log(&problem);
                return;
            }
        }
        // Our own interface may only be there since a moment ago.
        let _ = reply.send(self.way(via.as_ref()));
    }

    /// How a VPN reaches its servers: `via` is the VPN before it.
    pub(super) fn way(&self, via: Option<&Name>) -> Way {
        if let Some(via) = via {
            let offer = self.store.offer(via);
            return Way {
                interface: self
                    .device
                    .as_ref()
                    .map_or_default(|device| device.name().to_owned()),
                resolvers: offer.map_or_default(|offer| offer.dns.clone()),
                inside: true,
            };
        }
        Way {
            inside: false,
            interface: self.link.interface.clone().unwrap_or_default(),
            resolvers: self.link.resolvers.clone(),
        }
    }

    fn state(&mut self, name: &Name, state: State) {
        if let Some(id) = self.nodes.get(name).and_then(|node| node.id) {
            self.engine.set_state(id, state, Instant::now());
        }
        self.look();
    }

    /// It is over until the user starts it again. Its traffic stays stopped as the guard says.
    pub(super) fn end(&mut self, name: &Name, reason: &str) {
        self.close(name);
        if let Some(node) = self.nodes.get_mut(name) {
            node.let_go();
            node.session.clear();
            node.problem = Some(reason.to_owned());
            node.ended = true;
        }
        if let Err(error) = self.store.end(name, Some(reason.to_owned())) {
            self.log(&error.to_string());
        }
        self.look();
    }

    /// The user wants it again.
    pub(super) fn revive(&mut self, name: &Name) -> Result<(), String> {
        self.store
            .end(name, None)
            .map_err(|error| error.to_string())?;
        if let Some(node) = self.nodes.get_mut(name).filter(|node| node.ended) {
            node.ended = false;
            node.problem = None;
            if let Some(id) = node.id.take() {
                self.engine.remove(id);
            }
            self.sweep();
        }
        Ok(())
    }

    pub(super) fn told(&mut self, turn: u64, news: News) {
        if let Some(name) = self.turned(turn) {
            self.heard(&name, news);
        }
    }

    pub(super) fn told_by(&mut self, tunnel: Id, news: News) {
        let found = self.nodes.iter().find(|(_, node)| node.id == Some(tunnel));
        if let Some(name) = found.map(|(name, _)| name.clone()) {
            self.heard(&name, news);
        }
    }

    fn heard(&mut self, name: &Name, news: News) {
        if let Some(node) = self.nodes.get_mut(name) {
            node.overtake(&news);
        }
        match news.checked() {
            News::Packet(packet) => {
                let mut output = Vec::new();
                if let Some(id) = self.nodes.get(name).and_then(|node| node.id) {
                    self.engine.handed(id, packet, Instant::now(), &mut output);
                }
                self.send(output);
            }
            News::Offer(offer) => self.take_offer(name, offer),
            News::Connecting => {
                if let Some(node) = self.nodes.get_mut(name) {
                    node.asked = None;
                    node.problem = None;
                }
                self.state(name, State::Connecting);
            }
            News::Lost { reason } => {
                self.state(name, State::Lost);
                if let Some(node) = self.nodes.get_mut(name) {
                    node.problem = reason;
                }
            }
            News::Ask(question) => match question.checked() {
                Ok(question) => {
                    self.turn += 1;
                    let number = self.turn;
                    if let Some(node) = self.nodes.get_mut(name) {
                        if let Question::Text { reason, .. } = &question {
                            node.problem.clone_from(reason);
                        }
                        node.asked = Some((number, question));
                    }
                    self.state(name, State::Asks);
                }
                Err(problem) => self.end(name, problem),
            },
            News::Server { name: server } => {
                if let Some(node) = self.nodes.get_mut(name) {
                    node.proved = Some(server);
                }
            }
            News::Refused(purpose) => {
                if let Some(node) = self.nodes.get_mut(name) {
                    node.given.remove(&purpose);
                    node.session.remove(&purpose);
                }
                if let Err(error) = self.store.keep(name, purpose, None) {
                    self.log(&error.to_string());
                }
                self.learn(name, |known| {
                    known.refused.insert(purpose);
                });
            }
            News::Doubted(purpose) => {
                self.learn(name, |known| {
                    known.refused.insert(purpose);
                });
            }
            News::Worked(purpose) => self.learn(name, |known| {
                known.refused.remove(&purpose);
            }),
            News::Mutual => self.learn(name, |known| known.mutual = true),
            News::Ended { reason } => self.end(name, &reason),
        }
    }

    /// Writes down that a text goes out. Without an answer the driver hears that this was not possible.
    pub(super) fn sending(&mut self, turn: u64, purpose: Purpose, reply: &SyncSender<()>) {
        let Some(name) = self.turned(turn) else {
            return;
        };
        match self
            .store
            .learn(&name, |known| known.refused.extend([purpose]))
        {
            Ok(()) => drop(reply.send(())),
            Err(error) => self.log(&error.to_string()),
        }
    }

    pub(super) fn learn(&mut self, name: &Name, act: impl Fn(&mut Known)) {
        if let Err(error) = self.store.learn(name, act) {
            self.log(&error.to_string());
        }
    }

    /// An offer changes routes and the firewall, which takes long when it is a large one. A server that sends one after
    /// the other gets a tenth of the time, and only its last one counts.
    fn take_offer(&mut self, name: &Name, offer: Offer) {
        let began = Instant::now();
        let Some(node) = self.nodes.get_mut(name) else {
            return;
        };
        if began < node.calm {
            node.waiting = Some(offer);
            return;
        }
        node.waiting = None;
        if let Err(problem) = self.offered(name, offer) {
            self.end(
                name,
                &format!("the server hands out what cannot be: {problem}"),
            );
        }
        if let Some(node) = self.nodes.get_mut(name) {
            node.calm = Instant::now() + began.elapsed() * 9;
        }
    }

    /// Takes the offers that had to wait.
    pub(super) fn take_waiting(&mut self) {
        let now = Instant::now();
        let waiting: Vec<(Name, Offer)> = self
            .nodes
            .iter_mut()
            .filter(|(_, node)| node.calm <= now)
            .filter_map(|(name, node)| Some((name.clone(), node.waiting.take()?)))
            .collect();
        for (name, offer) in waiting {
            self.take_offer(&name, offer);
        }
    }

    pub(super) fn offered(&mut self, name: &Name, raw: Offer) -> Result<(), String> {
        raw.check().map_err(|error| error.to_string())?;
        let mut before = self.store.offer(name).cloned().unwrap_or_default();
        if let Some(wants) = self.claimed.get(name) {
            // It never carried these, so giving them up is no loss.
            before.networks.retain(|network| !wants.contains(network));
        }
        let waiting = self.wanted.get(name).map_or(&[][..], Vec::as_slice);
        let (offer, opens) = super::agree::keep(&before, &raw, waiting);
        offer.check().map_err(|error| error.to_string())?;
        let same = self.store.offer(name) == Some(&offer);
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        node.asked = None;
        node.problem = None;
        node.raw = Some(raw);
        node.opens = opens;
        let (id, given) = (node.id, std::mem::take(&mut node.given));
        for (purpose, (text, _)) in &given {
            node.session.insert(*purpose, text.clone());
        }
        let kept = self.store.worked(name, given);
        if let Some(id) = id {
            self.engine
                .offer(id, offer.clone(), self.link.mtu)
                .map_err(|error| error.to_string())?;
            if !same {
                // Those inside it talk from an address that is gone.
                for other in self.nodes.values_mut() {
                    if other.via.as_ref() != Some(name) {
                        continue;
                    }
                    if let Some(running) = other.running.as_mut() {
                        running.renew();
                    } else if let Some(id) = other.id.take() {
                        self.engine.remove(id);
                    }
                }
                self.sweep();
            }
        }
        if let Err(error) = kept.and_then(|()| self.store.offered(name, offer)) {
            self.log(&error.to_string());
        }
        self.state(name, State::Up);
        self.report(Self::arrange);
        self.start_all();
        Ok(())
    }

    /// The user answers a question.
    pub(super) fn answer(
        &mut self,
        name: &Name,
        number: u64,
        answer: Answer,
    ) -> Result<(), String> {
        let gone = || "this is not asked any more".to_owned();
        let node = self.nodes.get_mut(name).ok_or_else(gone)?;
        if matches!(&node.change, Some((asked, _)) if *asked == number) {
            return match answer {
                Answer::Agree {} => self.change(name, true),
                Answer::Cancel {} => self.change(name, false),
                _ => Err("this is no answer to that question".to_owned()),
            };
        }
        let question = match node.asked.take() {
            Some((asked, question)) if asked == number => question,
            other => {
                node.asked = other;
                return Err(gone());
            }
        };
        match (&question, &answer) {
            (_, Answer::Cancel {}) => {
                self.end(name, "signing in was cancelled");
                return Ok(());
            }
            (Question::Text { purpose, .. }, Answer::Text { text, keep }) => {
                node.given.insert(*purpose, (text.clone(), *keep));
            }
            (Question::Certificate { fingerprint, .. }, Answer::Trust {}) => self
                .store
                .trust(name, fingerprint.clone())
                .map_err(|error| error.to_string())?,
            (Question::Code { .. }, Answer::Text { .. })
            | (Question::Browser { .. }, Answer::Opened {}) => {}
            _ => {
                node.asked = Some((number, question));
                return Err("this is no answer to that question".to_owned());
            }
        }
        let mut output = Vec::new();
        if let Some(node) = self.nodes.get_mut(name) {
            if let Some(running) = node.running.as_mut() {
                running.answer(answer);
            } else if let Some(id) = node.id {
                self.engine.answer(id, answer, Instant::now(), &mut output);
            }
        }
        self.send(output);
        self.state(name, State::Connecting);
        Ok(())
    }

    /// Tells every driver that its connections may be dead, and which size fits now.
    pub(super) fn renew(&mut self) {
        for (name, node) in &mut self.nodes {
            if let Some(apart) = &node.apart {
                apart.order(Order::Renew);
            }
            if let Some(running) = node.running.as_mut() {
                running.renew();
                if let (Some(id), Some(offer)) = (node.id, self.store.offer(name)) {
                    // What does not fit now is told again with the next offer.
                    let _ = self.engine.offer(id, offer.clone(), self.link.mtu);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_gets_few_holes_and_none_for_the_dns_or_a_private_network() {
        let server = |text: &str| Server {
            address: text.parse().unwrap(),
            protocol: Protocol::Tcp,
        };
        let known = [Some("10.0.0.1:443".parse().unwrap())];
        let mut opened = BTreeSet::new();
        assert!(may_open(&known, &opened, server("10.0.0.1:443")));
        for bad in [
            "10.0.0.2:443",
            "127.0.0.1:443",
            "192.168.1.1:443",
            "8.8.8.8:53",
            "224.0.0.1:443",
            "0.0.0.0:443",
        ] {
            assert!(!may_open(&known, &opened, server(bad)), "{bad}");
        }
        for good in ["203.0.113.1:443", "203.0.113.2:443"] {
            assert!(may_open(&known, &opened, server(good)));
            opened.insert(server(good));
        }
        assert!(!may_open(&known, &opened, server("203.0.113.3:443")));
        assert!(may_open(&known, &opened, server("203.0.113.2:8443")));
        for port in 1..100 {
            let server = server(&format!("203.0.113.1:{port}"));
            if may_open(&known, &opened, server) {
                opened.insert(server);
            }
        }
        assert!(opened.len() < 10);
    }
}
