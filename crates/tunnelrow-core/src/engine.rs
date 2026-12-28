//! The router between the one interface of this machine and all VPNs.
//!
//! A program sees one address. On the way into a VPN it becomes the address that this VPN gave out, so two VPNs that
//! hand out the same address do not meet. A VPN that runs through another one is a datagram inside it.

use crate::adapter::{Action, Adapter, Health, State};
use crate::apart::{About, Order};
use crate::flows::{Flow, Flows, FragmentKey, Key};
use crate::kind::{Answer, News, Remote};
use crate::packet::{self, End, Fragment, Kind, Parsed, Refusal, UDP};
use crate::pieces::Pieces;
use crate::plan::{Table, Way};
use crate::profile::Offer;
use crate::text::{Domain, Name};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// The addresses of the interface: ours, the one that answers refusals, and the one that takes questions for the DNS.
pub const NEAR4: Ipv4Addr = Ipv4Addr::new(198, 18, 53, 1);
pub const ROUTER4: Ipv4Addr = Ipv4Addr::new(198, 18, 53, 2);
pub const DNS4: Ipv4Addr = Ipv4Addr::new(198, 18, 53, 53);
pub const NEAR6: Ipv6Addr = Ipv6Addr::new(0xfd74, 0x756e, 0x6e65, 0, 0, 0, 0, 1);
pub const ROUTER6: Ipv6Addr = Ipv6Addr::new(0xfd74, 0x756e, 0x6e65, 0, 0, 0, 0, 2);
pub const DNS6: Ipv6Addr = Ipv6Addr::new(0xfd74, 0x756e, 0x6e65, 0, 0, 0, 0, 0x53);
const DNS_PORT: u16 = 53;
const SMALLEST6: u16 = 1280;
const USUAL_INNER: u16 = 1420;
const SWEEP: Duration = Duration::from_secs(30);
const FIRST_CARRIER: u16 = 49_152;
const FIRST_QUESTION: u16 = 65_200;
const QUESTIONS: u16 = 256;

pub type Id = usize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// For the interface of this machine.
    Near(Vec<u8>),
    /// For a server, over the network that this machine is connected to.
    Far {
        tunnel: Id,
        to: SocketAddr,
        data: Vec<u8>,
    },
    /// For the driver of a VPN.
    Hand { tunnel: Id, data: Vec<u8> },
    /// What an adapter says about its VPN.
    Tell { tunnel: Id, news: News },
    /// For the process that an adapter runs in.
    Order { tunnel: Id, order: Order },
    /// The answer to a question of our own.
    Answer { ticket: u16, data: Vec<u8> },
}

/// Who answers questions for the DNS. Without a domain it answers all others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    pub domain: Option<Domain>,
    pub tunnel: Id,
    pub server: IpAddr,
}

struct Tunnel {
    adapter: Box<dyn Adapter>,
    offer: Offer,
    via: Option<Id>,
    /// The port that its datagrams have inside the VPN before it.
    carrier: u16,
    mtu: u16,
    received: u64,
    sent: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub received: u64,
    pub sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadTunnel {
    #[error("the VPN before it is not there")]
    NoCarrier,
    #[error("the VPN before it has no address of the kind of its server")]
    Family,
    #[error("too little room is left for its packets")]
    Room,
}

#[derive(Default)]
pub struct Engine {
    tunnels: BTreeMap<Id, Tunnel>,
    next: Id,
    /// Where the names in the table lead.
    names: Vec<(Name, Id)>,
    table: Table,
    resolvers: Vec<Resolver>,
    version: u64,
    flows: Flows,
    /// Datagrams of a VPN inside another one that arrive in pieces.
    pieces: Pieces,
    /// Our own questions inside a VPN, by the port that they use.
    questions: BTreeMap<u16, (Id, SocketAddr)>,
    swept: Option<Instant>,
}

fn near(six: bool) -> IpAddr {
    if six { NEAR6.into() } else { NEAR4.into() }
}

fn router(six: bool) -> IpAddr {
    if six { ROUTER6.into() } else { ROUTER4.into() }
}

pub fn is_dns(address: IpAddr) -> bool {
    address == IpAddr::V4(DNS4) || address == IpAddr::V6(DNS6)
}

/// The smallest size of a packet that every system has to be able to send.
fn smallest(offer: &Offer) -> u16 {
    if offer.address(true).is_some() {
        SMALLEST6
    } else {
        576
    }
}

fn headers(server: SocketAddr) -> u16 {
    if server.is_ipv6() { 48 } else { 28 }
}

enum Verdict {
    Go(Id, Option<IpAddr>),
    Refuse(Refusal),
    Drop,
}

impl Engine {
    /// The largest packet that a VPN runs over: that of the VPN before it, or else that of the network.
    pub fn outer(&self, via: Option<Id>, network: u16) -> u16 {
        // The server at the other end most likely has the usual size, and would cut larger answers in pieces.
        via.and_then(|via| self.mtu(via))
            .map_or(network, |mtu| mtu.min(USUAL_INNER))
    }

    /// The largest packet that fits into a VPN.
    fn room(
        &self,
        adapter: &dyn Adapter,
        offer: &Offer,
        via: Option<Id>,
        outer: u16,
    ) -> Result<u16, BadTunnel> {
        let mut mtu = outer;
        let servers = adapter.servers();
        if let Some(via) = via {
            let carrier = self.tunnels.get(&via).ok_or(BadTunnel::NoCarrier)?;
            mtu = self.outer(Some(via), outer);
            if servers
                .iter()
                .any(|server| carrier.offer.address(server.is_ipv6()).is_none())
            {
                return Err(BadTunnel::Family);
            }
        }
        let most = servers
            .iter()
            .map(|server| headers(*server))
            .max()
            .unwrap_or(0)
            .saturating_add(adapter.overhead());
        let room = mtu.saturating_sub(most);
        let room = room - room % adapter.step().max(1);
        let mtu = offer.mtu.map_or(room, |wanted| wanted.min(room));
        if mtu < smallest(offer) {
            return Err(BadTunnel::Room);
        }
        Ok(mtu)
    }

    /// Adds a VPN. `outer` is the largest packet of the network that it runs over, when that is not another VPN.
    pub fn add(
        &mut self,
        adapter: Box<dyn Adapter>,
        offer: Offer,
        via: Option<Id>,
        outer: u16,
    ) -> Result<Id, BadTunnel> {
        let mtu = self.room(adapter.as_ref(), &offer, via, outer)?;
        let id = self.next;
        self.next += 1;
        let carrier = FIRST_CARRIER + u16::try_from(id % 16_000).unwrap_or(0);
        self.tunnels.insert(
            id,
            Tunnel {
                adapter,
                offer,
                via,
                carrier,
                mtu,
                received: 0,
                sent: 0,
            },
        );
        Ok(id)
    }

    /// Takes what a VPN hands out now. Everything that runs through it has to be started again after this.
    pub fn offer(&mut self, id: Id, offer: Offer, outer: u16) -> Result<(), BadTunnel> {
        let tunnel = self.tunnels.get(&id).ok_or(BadTunnel::NoCarrier)?;
        let mtu = self.room(tunnel.adapter.as_ref(), &offer, tunnel.via, outer)?;
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.mtu = mtu;
            tunnel.offer = offer;
        }
        self.flows.forget(id);
        Ok(())
    }

    pub fn set_state(&mut self, id: Id, state: State, now: Instant) {
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.adapter.set_state(state, now);
        }
    }

    pub fn answer(&mut self, id: Id, answer: Answer, now: Instant, output: &mut Vec<Output>) {
        let mut actions = Vec::new();
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.adapter.answer(answer, now, &mut actions);
        }
        self.act(id, actions, now, output);
    }

    /// Lets a VPN say goodbye. It takes nothing after this, and holds its traffic until it is removed.
    pub fn close(&mut self, id: Id, now: Instant, output: &mut Vec<Output>) {
        let mut actions = Vec::new();
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.adapter.close(now, &mut actions);
            actions.retain(|action| matches!(action, Action::Send { .. }));
            let mut ended = Remote::default();
            ended.set_state(State::Ended, now);
            tunnel.adapter = Box::new(ended);
        }
        self.act(id, actions, now, output);
    }

    /// Takes a packet that the driver of a VPN got out of it.
    pub fn handed(&mut self, id: Id, packet: Vec<u8>, now: Instant, output: &mut Vec<Output>) {
        self.arrived(id, packet, now, output);
    }

    /// Takes a VPN away, and those that run through it.
    pub fn remove(&mut self, id: Id) {
        self.tunnels.remove(&id);
        self.flows.forget(id);
        self.questions.retain(|_, (tunnel, _)| *tunnel != id);
        let through: Vec<Id> = self
            .tunnels
            .iter()
            .filter(|(_, tunnel)| tunnel.via == Some(id))
            .map(|(id, _)| *id)
            .collect();
        for id in through {
            self.remove(id);
        }
    }

    /// Sets what goes where. Every connection is decided about again.
    pub fn arrange(&mut self, table: Table, names: Vec<(Name, Id)>, resolvers: Vec<Resolver>) {
        self.table = table;
        self.names = names;
        self.resolvers = resolvers;
        self.version += 1;
    }

    pub fn mtu(&self, id: Id) -> Option<u16> {
        self.tunnels.get(&id).map(|tunnel| tunnel.mtu)
    }

    pub fn health(&self, id: Id, now: Instant) -> Option<Health> {
        self.tunnels
            .get(&id)
            .map(|tunnel| tunnel.adapter.health(now))
    }

    pub fn weak(&self, id: Id) -> bool {
        let tunnel = self.tunnels.get(&id);
        tunnel.is_some_and(|tunnel| tunnel.adapter.weak())
    }

    pub fn is_usual(&self, id: Id) -> bool {
        let tunnel = self.tunnels.get(&id);
        tunnel.is_some_and(|tunnel| tunnel.adapter.is_usual())
    }

    pub fn unproven(&self, id: Id) -> bool {
        let tunnel = self.tunnels.get(&id);
        tunnel.is_some_and(|tunnel| tunnel.adapter.unproven())
    }

    pub fn traffic(&self, id: Id) -> Option<Traffic> {
        self.tunnels.get(&id).map(|tunnel| Traffic {
            received: tunnel.received,
            sent: tunnel.sent,
        })
    }

    pub fn flows(&self) -> usize {
        self.flows.len()
    }

    /// Asks something inside a VPN. The ticket comes back with the answer. `None` when this VPN cannot reach it.
    pub fn ask(
        &mut self,
        id: Id,
        server: SocketAddr,
        data: &[u8],
        now: Instant,
        output: &mut Vec<Output>,
    ) -> Option<u16> {
        let own = self.tunnels.get(&id)?.offer.address(server.is_ipv6())?;
        let ticket = (0..QUESTIONS)
            .map(|at| FIRST_QUESTION + at)
            .find(|port| !self.questions.contains_key(port))?;
        let packet = packet::datagram(SocketAddr::new(own, ticket), server, data)?;
        self.questions.insert(ticket, (id, server));
        if self.send(id, &packet, server.ip(), now, output) {
            return Some(ticket);
        }
        self.questions.remove(&ticket);
        None
    }

    pub fn forget(&mut self, ticket: u16) {
        self.questions.remove(&ticket);
    }

    pub fn renew(&mut self) {
        for tunnel in self.tunnels.values_mut() {
            tunnel.adapter.renew();
        }
    }

    pub fn tick(&mut self, now: Instant, output: &mut Vec<Output>) {
        let ids: Vec<Id> = self.tunnels.keys().copied().collect();
        for id in ids {
            let mut actions = Vec::new();
            if let Some(tunnel) = self.tunnels.get_mut(&id) {
                tunnel.adapter.tick(now, &mut actions);
            }
            self.act(id, actions, now, output);
        }
        if self
            .swept
            .is_none_or(|swept| now.duration_since(swept) >= SWEEP)
        {
            self.swept = Some(now);
            self.flows.sweep(now);
        }
    }

    /// Takes a packet of a program on this machine.
    pub fn near(&mut self, mut bytes: Vec<u8>, now: Instant, output: &mut Vec<Output>) {
        let Some(parsed) = packet::parse(&bytes) else {
            return;
        };
        let six = parsed.source.is_ipv6();
        match self.judge(&bytes, &parsed, now) {
            Verdict::Go(id, asked) => {
                let Some(tunnel) = self.tunnels.get(&id) else {
                    return;
                };
                let Some(own) = tunnel.offer.address(six) else {
                    return Self::refuse(&bytes, &parsed, Refusal::NoRoute, output);
                };
                if bytes.len() > usize::from(tunnel.mtu) {
                    let mtu = tunnel.mtu;
                    return Self::refuse(&bytes, &parsed, Refusal::TooBig(mtu), output);
                }
                let original = bytes.clone();
                let mut destination = parsed.destination;
                packet::readdress(&mut bytes, &parsed, End::Source, own);
                if let Some(server) = asked {
                    packet::readdress(&mut bytes, &parsed, End::Destination, server);
                    destination = server;
                }
                if !self.send(id, &bytes, destination, now, output) {
                    Self::refuse(&original, &parsed, Refusal::NoRoute, output);
                }
            }
            Verdict::Refuse(why) => Self::refuse(&bytes, &parsed, why, output),
            Verdict::Drop => {}
        }
    }

    /// Takes a datagram that arrived over the network of this machine.
    pub fn far(
        &mut self,
        id: Id,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
        output: &mut Vec<Output>,
    ) {
        if self
            .tunnels
            .get(&id)
            .is_some_and(|tunnel| tunnel.via.is_none())
        {
            self.unwrap(id, from, data, now, output);
        }
    }

    fn refuse(bytes: &[u8], parsed: &Parsed, why: Refusal, output: &mut Vec<Output>) {
        if !parsed.destination.is_multicast()
            && let Some(answer) =
                packet::refuse(bytes, parsed, router(parsed.source.is_ipv6()), why)
        {
            output.push(Output::Near(answer));
        }
    }

    fn judge(&mut self, bytes: &[u8], parsed: &Parsed, now: Instant) -> Verdict {
        if parsed.source != near(parsed.source.is_ipv6()) {
            return Verdict::Drop;
        }
        let rest = |id| FragmentKey {
            far: parsed.destination,
            protocol: parsed.protocol,
            id,
            incoming: false,
        };
        if let Fragment::Later(id) = parsed.fragment {
            return match self.flows.fragment(&rest(id), now) {
                Some(flow) => Verdict::Go(flow.tunnel, flow.asked),
                None => Verdict::Drop,
            };
        }
        let (near, far_port) = match packet::kind(bytes, parsed) {
            Some(Kind::Ports(near, far)) => (near, far),
            Some(Kind::EchoRequest(id)) => (id, 0),
            Some(Kind::Other) if !matches!(parsed.protocol, packet::ICMP | packet::ICMP6) => (0, 0),
            _ => return Verdict::Drop,
        };
        let (tunnel, asked) = match self.decide(bytes, parsed, far_port) {
            Ok(decision) => decision,
            Err(refusal) => return Verdict::Refuse(refusal),
        };
        let key = Key {
            protocol: parsed.protocol,
            near,
            far: asked.unwrap_or(parsed.destination),
            far_port,
        };
        if self.carries(tunnel, &key) {
            return Verdict::Refuse(Refusal::Forbidden);
        }
        let flow = Flow {
            tunnel,
            asked: asked.map(|_| parsed.destination),
            decided: self.version,
            used: now,
        };
        self.flows.put(key, flow);
        if let Fragment::First(id) = parsed.fragment {
            self.flows.put_fragment(rest(id), Flow { asked, ..flow });
        }
        Verdict::Go(tunnel, asked)
    }

    /// The VPN for a packet, and the server that really answers a question for the DNS.
    fn decide(
        &self,
        bytes: &[u8],
        parsed: &Parsed,
        port: u16,
    ) -> Result<(Id, Option<IpAddr>), Refusal> {
        if is_dns(parsed.destination) {
            if port != DNS_PORT {
                return Err(Refusal::Forbidden);
            }
            let name = packet::datagram_data(bytes, parsed).and_then(crate::dns::question);
            let resolver = self
                .resolver(name.as_deref(), parsed.destination.is_ipv6())
                .ok_or(Refusal::NoRoute)?;
            return Ok((resolver.tunnel, Some(resolver.server)));
        }
        let entry = self
            .table
            .find(parsed.destination)
            .ok_or(Refusal::NoRoute)?;
        match &entry.way {
            Way::Through(name) => {
                let found = self.names.iter().find(|(other, _)| other == name);
                found.map(|(_, id)| (*id, None)).ok_or(Refusal::Forbidden)
            }
            Way::Direct => Err(Refusal::NoRoute),
            Way::Block => Err(Refusal::Forbidden),
        }
    }

    fn resolver(&self, name: Option<&str>, six: bool) -> Option<&Resolver> {
        let fits = |resolver: &&Resolver| resolver.server.is_ipv6() == six;
        let covers = |resolver: &&Resolver| {
            name.is_some_and(|name| {
                resolver
                    .domain
                    .as_ref()
                    .is_some_and(|domain| domain.covers(name))
            })
        };
        self.resolvers
            .iter()
            .filter(fits)
            .filter(covers)
            .max_by_key(|resolver| resolver.domain.as_ref().map(|domain| domain.as_str().len()))
            .or_else(|| {
                self.resolvers
                    .iter()
                    .filter(fits)
                    .find(|resolver| resolver.domain.is_none())
            })
    }

    /// True when we use this port ourselves for the same server inside this VPN.
    fn carries(&self, tunnel: Id, key: &Key) -> bool {
        let far = SocketAddr::new(key.far, key.far_port);
        if key.protocol == UDP && self.questions.get(&key.near) == Some(&(tunnel, far)) {
            return true;
        }
        key.protocol == UDP
            && self.tunnels.values().any(|inner| {
                inner.via == Some(tunnel)
                    && inner.carrier == key.near
                    && inner.adapter.servers().contains(&far)
            })
    }

    fn send(
        &mut self,
        id: Id,
        bytes: &[u8],
        destination: IpAddr,
        now: Instant,
        output: &mut Vec<Output>,
    ) -> bool {
        let mut actions = Vec::new();
        let Some(tunnel) = self.tunnels.get_mut(&id) else {
            return false;
        };
        let taken = tunnel
            .adapter
            .outbound(bytes, destination, now, &mut actions);
        if taken {
            tunnel.sent += bytes.len() as u64;
        }
        self.act(id, actions, now, output);
        taken
    }

    fn allows(&self, id: Id, server: SocketAddr) -> bool {
        self.tunnels
            .get(&id)
            .is_some_and(|tunnel| tunnel.adapter.allows(server))
    }

    /// Does what an adapter in another process wants.
    pub fn perform(&mut self, id: Id, action: Action, now: Instant, output: &mut Vec<Output>) {
        self.act(id, vec![action], now, output);
    }

    pub fn learn(&mut self, id: Id, about: About, now: Instant) {
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.adapter.learn(about, now);
        }
    }

    fn act(&mut self, id: Id, actions: Vec<Action>, now: Instant, output: &mut Vec<Output>) {
        for action in actions {
            match action {
                Action::Send { to, data } if self.allows(id, to) => {
                    self.wrap(id, to, data, now, output);
                }
                Action::Send { .. } => {}
                Action::Receive(bytes) => self.arrived(id, bytes, now, output),
                Action::Hand(data) => output.push(Output::Hand { tunnel: id, data }),
                Action::Tell(news) => output.push(Output::Tell { tunnel: id, news }),
                Action::Order(order) => output.push(Output::Order { tunnel: id, order }),
            }
        }
    }

    /// Sends what a VPN says to its server: over the network, or inside the VPN before it.
    fn wrap(
        &mut self,
        id: Id,
        to: SocketAddr,
        data: Vec<u8>,
        now: Instant,
        output: &mut Vec<Output>,
    ) {
        let Some(tunnel) = self.tunnels.get(&id) else {
            return;
        };
        let Some(via) = tunnel.via else {
            output.push(Output::Far {
                tunnel: id,
                to,
                data,
            });
            return;
        };
        let source = self
            .tunnels
            .get(&via)
            .and_then(|outer| outer.offer.address(to.is_ipv6()));
        let packet = source.and_then(|source| {
            packet::datagram(SocketAddr::new(source, tunnel.carrier), to, &data)
        });
        if let Some(packet) = packet {
            self.send(via, &packet, to.ip(), now, output);
        }
    }

    fn unwrap(
        &mut self,
        id: Id,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
        output: &mut Vec<Output>,
    ) {
        let mut actions = Vec::new();
        if let Some(tunnel) = self.tunnels.get_mut(&id) {
            tunnel.adapter.inbound(data, from, now, &mut actions);
        }
        self.act(id, actions, now, output);
    }

    /// Takes a packet out of a VPN. The server may be hostile: only answers go on.
    fn arrived(&mut self, id: Id, bytes: Vec<u8>, now: Instant, output: &mut Vec<Output>) {
        let Some(parsed) = packet::parse(&bytes) else {
            return;
        };
        let six = parsed.source.is_ipv6();
        let Some(tunnel) = self.tunnels.get_mut(&id) else {
            return;
        };
        if tunnel.offer.address(six) != Some(parsed.destination) {
            return;
        }
        tunnel.received += bytes.len() as u64;
        let rest = |fragment| FragmentKey {
            far: parsed.source,
            protocol: parsed.protocol,
            id: fragment,
            incoming: true,
        };
        if parsed.fragment != Fragment::Whole
            && parsed.protocol == UDP
            && self.is_server(id, parsed.source)
        {
            if let Some(whole) = self.pieces.add(id, &bytes, &parsed, now) {
                self.arrived(id, whole, now, output);
            }
            return;
        }
        if let Fragment::Later(fragment) = parsed.fragment {
            if let Some(flow) = self
                .flows
                .fragment(&rest(fragment), now)
                .filter(|flow| flow.tunnel == id)
            {
                Self::hand_over(bytes, &parsed, flow, output);
            }
            return;
        }
        let key = match packet::kind(&bytes, &parsed) {
            Some(Kind::Ports(far_port, near)) => Key {
                protocol: parsed.protocol,
                near,
                far: parsed.source,
                far_port,
            },
            Some(Kind::EchoReply(near)) => Key {
                protocol: parsed.protocol,
                near,
                far: parsed.source,
                far_port: 0,
            },
            Some(Kind::Other) if !matches!(parsed.protocol, packet::ICMP | packet::ICMP6) => Key {
                protocol: parsed.protocol,
                near: 0,
                far: parsed.source,
                far_port: 0,
            },
            Some(Kind::About(at)) => {
                return self.error_arrived(id, bytes, &parsed, at, now, output);
            }
            _ => return,
        };
        if let Some(inner) = self.carried(id, &key) {
            if let Some(data) = packet::datagram_data(&bytes, &parsed) {
                let data = data.to_vec();
                self.unwrap(
                    inner,
                    SocketAddr::new(key.far, key.far_port),
                    &data,
                    now,
                    output,
                );
            }
            return;
        }
        if key.protocol == UDP
            && self.questions.get(&key.near) == Some(&(id, SocketAddr::new(key.far, key.far_port)))
        {
            if let Some(data) = packet::datagram_data(&bytes, &parsed) {
                output.push(Output::Answer {
                    ticket: key.near,
                    data: data.to_vec(),
                });
            }
            return;
        }
        let Some(flow) = self.flows.get(&key, now).filter(|flow| flow.tunnel == id) else {
            return;
        };
        if let Fragment::First(fragment) = parsed.fragment {
            self.flows
                .put_fragment(rest(fragment), Flow { used: now, ..flow });
        }
        Self::hand_over(bytes, &parsed, flow, output);
    }

    /// Gives an answer to the program that asked.
    fn hand_over(mut bytes: Vec<u8>, parsed: &Parsed, flow: Flow, output: &mut Vec<Output>) {
        if let Some(asked) = flow.asked {
            packet::readdress(&mut bytes, parsed, End::Source, asked);
        }
        packet::readdress(
            &mut bytes,
            parsed,
            End::Destination,
            near(parsed.source.is_ipv6()),
        );
        output.push(Output::Near(bytes));
    }

    /// True when a VPN that runs through this one has its server there.
    fn is_server(&self, outer: Id, address: IpAddr) -> bool {
        let through = |inner: &&Tunnel| inner.via == Some(outer);
        self.tunnels.values().filter(through).any(|inner| {
            inner
                .adapter
                .servers()
                .iter()
                .any(|server| server.ip() == address)
        })
    }

    /// The VPN whose datagrams this one carries.
    fn carried(&self, outer: Id, key: &Key) -> Option<Id> {
        let from = SocketAddr::new(key.far, key.far_port);
        self.tunnels
            .iter()
            .find(|(_, inner)| {
                key.protocol == UDP
                    && inner.via == Some(outer)
                    && inner.carrier == key.near
                    && inner.adapter.servers().contains(&from)
            })
            .map(|(id, _)| *id)
    }

    fn error_arrived(
        &mut self,
        id: Id,
        mut bytes: Vec<u8>,
        parsed: &Parsed,
        at: usize,
        now: Instant,
        output: &mut Vec<Output>,
    ) {
        let six = parsed.source.is_ipv6();
        let Some((inner, kind)) = packet::quoted(&bytes, at) else {
            return;
        };
        let (near_port, far_port) = match kind {
            Kind::Ports(near, far) => (near, far),
            Kind::EchoRequest(near) => (near, 0),
            _ => return,
        };
        let own = self
            .tunnels
            .get(&id)
            .and_then(|tunnel| tunnel.offer.address(six));
        let key = Key {
            protocol: inner.protocol,
            near: near_port,
            far: inner.destination,
            far_port,
        };
        let known = self
            .flows
            .get(&key, now)
            .is_some_and(|flow| flow.tunnel == id && flow.asked.is_none());
        if !known || Some(inner.source) != own {
            return;
        }
        packet::readdress(&mut bytes, parsed, End::Destination, near(six));
        let parsed = Parsed {
            destination: near(six),
            ..*parsed
        };
        packet::readdress_quoted(&mut bytes, &parsed, at, &inner, near(six));
        output.push(Output::Near(bytes));
    }
}
