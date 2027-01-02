//! Takes the packets that a machine sends to the internet, and gives the ones that come back.

use crate::gateway::{Asks, Gateway, Knows, Said};
use crate::web::Web;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tunnelrow_core::packet::{self, End, Kind, UDP};
use tunnelrow_openvpn::lab as openvpn;

pub const WHO: u16 = 7;
pub const PORT: u16 = 51_820;
pub const OPENVPN: u16 = 1194;
const DNS: u16 = 53;
const MOST: usize = 2048;

/// A key pair made from one number. Only for tests.
pub fn keys(seed: u8) -> (String, String) {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let secret = StaticSecret::from([seed; 32]);
    (
        engine.encode(secret.to_bytes()),
        engine.encode(PublicKey::from(&secret).as_bytes()),
    )
}

enum Tunnel {
    WireGuard(Box<Tunn>),
    OpenVpn(Box<openvpn::Server>),
    L2tp(Box<Gateway>),
}

impl Tunnel {
    fn listens(&self, port: u16) -> bool {
        match self {
            Self::WireGuard(_) => port == PORT,
            Self::OpenVpn(_) => port == OPENVPN,
            Self::L2tp(_) => matches!(port, 500 | 4500),
        }
    }
}

struct Server {
    tunnel: Tunnel,
    /// Addresses of this server on the internet.
    addresses: Vec<IpAddr>,
    /// Addresses that it gave to the client.
    clients: Vec<IpAddr>,
    peer: Option<(IpAddr, SocketAddr)>,
    awake: bool,
}

/// The answer to a ping of IPv4.
fn echo(bytes: &[u8]) -> Option<Vec<u8>> {
    let start = usize::from(bytes.first()? & 15) * 4;
    if bytes[0] >> 4 != 4 || bytes[9] != packet::ICMP || *bytes.get(start)? != 8 {
        return None;
    }
    let mut answer = bytes.to_vec();
    answer[12..20].rotate_left(4);
    answer[start] = 0;
    // The first byte of the sum was 8 more, so the check of all has to be that much less.
    let sum = u16::from_be_bytes([bytes[start + 2], bytes[start + 3]]);
    let (sum, over) = sum.overflowing_add(0x0800);
    let sum = sum + u16::from(over);
    answer[start + 2..start + 4].copy_from_slice(&sum.to_be_bytes());
    Some(answer)
}

/// What a server is made of.
pub struct Setup<'a> {
    pub seed: u8,
    pub client_seed: u8,
    pub addresses: &'a [&'a str],
    pub clients: &'a [&'a str],
}

/// The internet around a machine.
#[derive(Default)]
pub struct World {
    machine: Vec<IpAddr>,
    web: Web,
    servers: Vec<Server>,
    names: HashMap<String, IpAddr>,
    /// Which host each name was asked of, and by whom.
    pub asked: Vec<(String, IpAddr, IpAddr)>,
    /// Addresses that do not answer.
    dark: Vec<IpAddr>,
    /// Every pair that was seen on the wire of the machine, with the number of packets.
    pub wire: BTreeMap<(IpAddr, IpAddr, u8), u64>,
}

fn addresses(list: &[&str]) -> Vec<IpAddr> {
    list.iter()
        .map(|text| text.parse().expect("an address"))
        .collect()
}

impl World {
    pub fn new(machine: &[&str]) -> Self {
        Self {
            machine: addresses(machine),
            ..Self::default()
        }
    }

    pub fn server(&mut self, setup: &Setup<'_>) {
        let client = PublicKey::from(&StaticSecret::from([setup.client_seed; 32]));
        // A test makes more connections than a server of the internet would allow.
        let secret = StaticSecret::from([setup.seed; 32]);
        let limiter = RateLimiter::new(&PublicKey::from(&secret), u64::MAX);
        let tunnel = Tunn::new(
            secret,
            client,
            None,
            None,
            u32::from(setup.seed),
            Some(Arc::new(limiter)),
        );
        self.servers.push(Server {
            tunnel: Tunnel::WireGuard(Box::new(tunnel)),
            addresses: addresses(setup.addresses),
            clients: addresses(setup.clients),
            peer: None,
            awake: true,
        });
    }

    /// Adds a server of `OpenVPN`. Gives the file for its client.
    pub fn openvpn(&mut self, address: &str, client: &str, push: &str) -> String {
        let papers = openvpn::Papers::new("server.example");
        let server = openvpn::Server::new(&openvpn::Setup {
            certificate: &papers.certificate,
            key: &papers.key,
            hidden: None,
            push,
            old: false,
        });
        self.servers.push(Server {
            tunnel: Tunnel::OpenVpn(Box::new(server)),
            addresses: addresses(&[address]),
            clients: addresses(&[client]),
            peer: None,
            awake: true,
        });
        format!(
            "client\ndev tun\nremote {address} {OPENVPN} udp\nremote-cert-tls server\nup /usr/bin/false\n<ca>\n{}</ca>\n",
            papers.authority
        )
    }

    /// A server for L2TP over `IPsec`, and the address that it gives to its client.
    pub fn gateway(&mut self, address: &str, client: Ipv4Addr, dns: Ipv4Addr) {
        self.servers.push(Server {
            tunnel: Tunnel::L2tp(Box::new(Gateway::new(client, dns))),
            addresses: addresses(&[address]),
            clients: vec![client.into()],
            peer: None,
            awake: true,
        });
    }

    /// Makes the server for L2TP one of long ago: it only knows old ciphers, and takes the password as it is.
    pub fn grows_old(&mut self) {
        self.with_gateway(|gateway| {
            gateway.knows(Knows::Old);
            gateway.knows_for_esp(Knows::Old);
            gateway.asks = Asks::Plain;
            Said::default()
        });
    }

    /// Lets a server for L2TP do something by itself. Gives what the machine gets of that.
    pub fn with_gateway(&mut self, act: impl FnOnce(&mut Gateway) -> Said) -> Vec<Vec<u8>> {
        let mut back = Vec::new();
        for at in 0..self.servers.len() {
            if let Tunnel::L2tp(gateway) = &mut self.servers[at].tunnel {
                for (port, data) in act(gateway).datagrams {
                    self.answer(at, port, &data, &mut back);
                }
                break;
            }
        }
        back
    }

    pub fn name(&mut self, name: &str, address: &str) {
        self.names
            .insert(name.to_owned(), address.parse().expect("an address"));
    }

    /// Lets this port of every address without a server of its own lead to one on this machine.
    pub fn lead(&mut self, port: u16, to: SocketAddr) {
        self.web.lead(port, to);
    }

    /// Pulls the plug of a server, or puts it back.
    pub fn power(&mut self, address: &str, awake: bool) {
        let address: IpAddr = address.parse().expect("an address");
        self.dark.retain(|other| *other != address);
        if !awake {
            self.dark.push(address);
        }
        for server in &mut self.servers {
            if server.addresses.contains(&address) {
                server.awake = awake;
            }
        }
    }

    /// Takes a packet from the wire of the machine.
    pub fn take(&mut self, bytes: Vec<u8>) -> Vec<Vec<u8>> {
        let mut back = Vec::new();
        if let Some(parsed) = packet::parse(&bytes) {
            *self
                .wire
                .entry((parsed.source, parsed.destination, parsed.protocol))
                .or_default() += 1;
            self.travel(bytes, &mut back);
        }
        back
    }

    /// Lets time pass for what has to be sent again.
    pub fn tick(&mut self) -> Vec<Vec<u8>> {
        let mut back = Vec::new();
        for answer in self.web.tick() {
            self.travel(answer, &mut back);
        }
        back
    }

    /// A packet that a server sends into the tunnel by itself.
    pub fn intrude(&mut self, server: usize, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut back = Vec::new();
        self.enter_tunnel(server, bytes, &mut back);
        back
    }

    fn travel(&mut self, bytes: Vec<u8>, back: &mut Vec<Vec<u8>>) {
        let Some(parsed) = packet::parse(&bytes) else {
            return;
        };
        if self.machine.contains(&parsed.destination) {
            back.push(bytes);
            return;
        }
        if self.dark.contains(&parsed.destination) {
            return;
        }
        let Some(at) = self
            .servers
            .iter()
            .position(|server| server.addresses.contains(&parsed.destination))
        else {
            if parsed.protocol == packet::TCP {
                for answer in self.web.take(bytes) {
                    self.travel(answer, back);
                }
                return;
            }
            if let Some(answer) = self.serve(&bytes) {
                self.travel(answer, back);
            }
            return;
        };
        if !self.servers[at].awake {
            return;
        }
        match packet::kind(&bytes, &parsed) {
            Some(Kind::Ports(from, port))
                if parsed.protocol == UDP && self.servers[at].tunnel.listens(port) =>
            {
                if let Some(data) = packet::datagram_data(&bytes, &parsed) {
                    let peer = SocketAddr::new(parsed.source, from);
                    if let Tunnel::L2tp(gateway) = &mut self.servers[at].tunnel {
                        let said = gateway.take(port, data, Instant::now());
                        self.servers[at].peer = Some((parsed.destination, peer));
                        for (port, data) in said.datagrams {
                            self.answer(at, port, &data, back);
                        }
                        for inner in said.packets {
                            self.leave_server(at, inner, back);
                        }
                        return;
                    }
                    self.leave_tunnel(at, (parsed.destination, peer), data.to_vec(), back);
                }
            }
            _ => {
                let inner = self.servers[at].clients.iter().copied();
                if let Some(inner) = inner
                    .into_iter()
                    .find(|inner| inner.is_ipv6() == parsed.source.is_ipv6())
                {
                    let mut bytes = bytes;
                    packet::readdress(&mut bytes, &parsed, End::Destination, inner);
                    self.enter_tunnel(at, &bytes, back);
                }
            }
        }
    }

    fn enter_tunnel(&mut self, at: usize, bytes: &[u8], back: &mut Vec<Vec<u8>>) {
        let mut buffer = [0; MOST];
        let datagrams = match &mut self.servers[at].tunnel {
            Tunnel::WireGuard(tunnel) => match tunnel.encapsulate(bytes, &mut buffer) {
                TunnResult::WriteToNetwork(data) => vec![(PORT, data.to_vec())],
                _ => Vec::new(),
            },
            Tunnel::OpenVpn(server) => server
                .send(bytes)
                .map(|data| (OPENVPN, data))
                .into_iter()
                .collect(),
            Tunnel::L2tp(gateway) => gateway.enter(bytes).datagrams,
        };
        for (port, data) in datagrams {
            self.answer(at, port, &data, back);
        }
    }

    fn answer(&mut self, at: usize, port: u16, data: &[u8], back: &mut Vec<Vec<u8>>) {
        if let Some((own, peer)) = self.servers[at].peer
            && let Some(bytes) = packet::datagram(SocketAddr::new(own, port), peer, data)
        {
            self.travel(bytes, back);
        }
    }

    fn leave_tunnel(
        &mut self,
        at: usize,
        peer: (IpAddr, SocketAddr),
        mut data: Vec<u8>,
        back: &mut Vec<Vec<u8>>,
    ) {
        let mut buffer = [0; MOST];
        if let Tunnel::OpenVpn(server) = &mut self.servers[at].tunnel {
            let answers = server.take(&data);
            let packets = std::mem::take(&mut server.packets);
            self.servers[at].peer = Some(peer);
            for answer in answers {
                self.answer(at, OPENVPN, &answer, back);
            }
            for packet in packets {
                self.leave_server(at, packet, back);
            }
            return;
        }
        loop {
            let Tunnel::WireGuard(tunnel) = &mut self.servers[at].tunnel else {
                return;
            };
            match tunnel.decapsulate(None, &data, &mut buffer) {
                TunnResult::WriteToNetwork(answer) => {
                    let answer = answer.to_vec();
                    self.servers[at].peer = Some(peer);
                    self.answer(at, PORT, &answer, back);
                    data.clear();
                }
                TunnResult::WriteToTunnelV4(inner, _) | TunnResult::WriteToTunnelV6(inner, _) => {
                    let inner = inner.to_vec();
                    self.servers[at].peer = Some(peer);
                    return self.leave_server(at, inner, back);
                }
                _ => return,
            }
        }
    }

    /// A packet of a client comes out at a server and goes on with the address of that.
    fn leave_server(&mut self, at: usize, mut inner: Vec<u8>, back: &mut Vec<Vec<u8>>) {
        let Some(parsed) = packet::parse(&inner) else {
            return;
        };
        if !self.servers[at].clients.contains(&parsed.source) {
            return;
        }
        let own = self.servers[at].addresses.iter().copied();
        let same = |own: &IpAddr| own.is_ipv6() == parsed.source.is_ipv6();
        if let Some(own) = own.into_iter().find(same) {
            packet::readdress(&mut inner, &parsed, End::Source, own);
            self.travel(inner, back);
        }
    }

    /// Every other address is a host that says who asked.
    fn serve(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let parsed = packet::parse(bytes)?;
        let Kind::Ports(from, to) = packet::kind(bytes, &parsed)? else {
            return echo(bytes);
        };
        let data = packet::datagram_data(bytes, &parsed)?;
        let (near, far) = (
            SocketAddr::new(parsed.source, from),
            SocketAddr::new(parsed.destination, to),
        );
        let answer = match to {
            WHO if data.starts_with(b"size ") => {
                vec![b'x'; std::str::from_utf8(&data[5..]).ok()?.trim().parse().ok()?]
            }
            WHO => parsed.source.to_string().into_bytes(),
            DNS => {
                let name = tunnelrow_core::dns::question(data)?;
                self.asked
                    .push((name.clone(), parsed.destination, parsed.source));
                let who = (name == "myip.opendns.com").then_some(parsed.source);
                self.look_up(data, &name, who)
            }
            _ => return None,
        };
        packet::datagram(far, near, &answer)
    }

    fn look_up(&self, question: &[u8], name: &str, known: Option<IpAddr>) -> Vec<u8> {
        let mut answer = question.to_vec();
        answer.truncate(12 + name.len() + 2 + 4);
        answer[2] = 0x81;
        answer[6..12].fill(0);
        let six = answer[answer.len() - 3] == 28;
        match known.or_else(|| self.names.get(name).copied()) {
            None => answer[3] = 0x83,
            Some(address) => {
                answer[3] = 0x80;
                if address.is_ipv6() == six {
                    answer[7] = 1;
                    answer.extend([
                        0xc0,
                        12,
                        0,
                        if six { 28 } else { 1 },
                        0,
                        1,
                        0,
                        0,
                        0,
                        60,
                        0,
                        if six { 16 } else { 4 },
                    ]);
                    match address {
                        IpAddr::V4(address) => answer.extend(address.octets()),
                        IpAddr::V6(address) => answer.extend(address.octets()),
                    }
                }
            }
        }
        answer
    }
}
