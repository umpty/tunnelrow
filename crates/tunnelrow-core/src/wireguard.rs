//! `WireGuard` as an adapter. The protocol itself is that of `boringtun`, in the version that defguard maintains.

use crate::adapter::{Action, Adapter, Health, State};
use crate::profile::{SecretKey, WireGuard};
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const OVERHEAD: u16 = 32;
const BLOCK: u16 = 16;
const ROOM: usize = 148;
/// Any datagram fits. A packet that waited for the keys comes out at any moment, whatever came in.
const SCRATCH: usize = 1 << 16;
/// Long enough for a server that answers late, and for the ten seconds after which `WireGuard` answers by itself.
const PATIENCE: Duration = Duration::from_secs(15);
const RETRY: Duration = Duration::from_secs(5);

struct Peer {
    tunnel: Tunn,
    key: [u8; 32],
    server: SocketAddr,
    networks: Vec<IpNet>,
    index: u32,
    /// Since when something was sent that the server has to answer, and did not.
    unanswered: Option<Instant>,
    tried: Option<Instant>,
    /// The server may have forgotten the keys.
    stale: bool,
}

pub struct Device {
    private_key: StaticSecret,
    public_key: PublicKey,
    peers: Vec<Peer>,
    scratch: Vec<u8>,
}

impl Device {
    /// `servers` are the addresses of the servers in the order of the profile. `index` tells sessions apart.
    pub fn new(
        wireguard: &WireGuard,
        private_key: &SecretKey,
        shared_keys: &[Option<SecretKey>],
        servers: &[SocketAddr],
        index: u32,
    ) -> Self {
        let secret = StaticSecret::from(private_key.bytes());
        let peers = wireguard
            .peers
            .iter()
            .zip(servers)
            .enumerate()
            .map(|(at, (peer, server))| Peer {
                tunnel: Tunn::new(
                    secret.clone(),
                    PublicKey::from(peer.public_key.0),
                    shared_keys
                        .get(at)
                        .and_then(Option::as_ref)
                        .map(SecretKey::bytes),
                    peer.keepalive,
                    index.wrapping_add(u32::try_from(at).unwrap_or(0)),
                    None,
                ),
                key: peer.public_key.0,
                index: index.wrapping_add(u32::try_from(at).unwrap_or(0)),
                server: *server,
                networks: peer.networks.clone(),
                unanswered: None,
                tried: None,
                stale: false,
            })
            .collect();
        Self {
            public_key: PublicKey::from(&secret),
            private_key: secret,
            peers,
            scratch: vec![0; SCRATCH + usize::from(OVERHEAD)],
        }
    }

    fn best(&self, address: IpAddr) -> Option<usize> {
        let longest = |peer: &Peer| {
            peer.networks
                .iter()
                .filter(|network| network.contains(&address))
                .map(IpNet::prefix_len)
                .max()
        };
        self.peers
            .iter()
            .enumerate()
            .filter_map(|(at, peer)| Some((longest(peer)?, at)))
            .max_by_key(|(length, at)| (*length, std::cmp::Reverse(*at)))
            .map(|(_, at)| at)
    }

    /// Finds whom a message is from. The tunnel of that server then checks it.
    fn sender(&self, data: &[u8]) -> Option<usize> {
        let index = match Tunn::parse_incoming_packet(data).ok()? {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.private_key, &self.public_key, &init).ok()?;
                return self
                    .peers
                    .iter()
                    .position(|peer| peer.key == half.peer_static_public);
            }
            Packet::HandshakeResponse(packet) => packet.receiver_idx,
            Packet::PacketCookieReply(packet) => packet.receiver_idx,
            Packet::PacketData(packet) => packet.receiver_idx,
        };
        self.peers.iter().position(|peer| peer.index == index >> 8)
    }
}

impl Peer {
    fn sent(&mut self, data: &[u8], now: Instant, actions: &mut Vec<Action>) {
        let keepalive = data.len() == usize::from(OVERHEAD);
        if !keepalive {
            self.unanswered.get_or_insert(now);
        }
        actions.push(Action::Send {
            to: self.server,
            data: data.to_vec(),
        });
    }
}

impl Adapter for Device {
    fn outbound(
        &mut self,
        packet: &[u8],
        destination: IpAddr,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        let Some(peer) = self.best(destination).and_then(|at| self.peers.get_mut(at)) else {
            return false;
        };
        if packet.len() > SCRATCH {
            return false;
        }
        let buffer = self.scratch.as_mut_slice();
        if let TunnResult::WriteToNetwork(data) = peer.tunnel.encapsulate(packet, buffer) {
            peer.sent(data, now, actions);
        }
        true
    }

    fn inbound(&mut self, data: &[u8], from: SocketAddr, _: Instant, actions: &mut Vec<Action>) {
        let Some(peer) = self.sender(data).and_then(|at| self.peers.get_mut(at)) else {
            return;
        };
        if data.len() > SCRATCH {
            return;
        }
        let buffer = self.scratch.as_mut_slice();
        let mut data = data;
        loop {
            match peer.tunnel.decapsulate(Some(from.ip()), data, buffer) {
                TunnResult::WriteToNetwork(answer) => {
                    peer.unanswered = None;
                    actions.push(Action::Send {
                        to: peer.server,
                        data: answer.to_vec(),
                    });
                    data = &[];
                }
                TunnResult::WriteToTunnelV4(packet, source) => {
                    peer.unanswered = None;
                    if peer
                        .networks
                        .iter()
                        .any(|network| network.contains(&IpAddr::V4(source)))
                    {
                        actions.push(Action::Receive(packet.to_vec()));
                    }
                    return;
                }
                TunnResult::WriteToTunnelV6(packet, source) => {
                    peer.unanswered = None;
                    if peer
                        .networks
                        .iter()
                        .any(|network| network.contains(&IpAddr::V6(source)))
                    {
                        actions.push(Action::Receive(packet.to_vec()));
                    }
                    return;
                }
                TunnResult::Done => {
                    peer.unanswered = None;
                    return;
                }
                TunnResult::Err(_) => return,
            }
        }
    }

    fn tick(&mut self, now: Instant, actions: &mut Vec<Action>) {
        for peer in &mut self.peers {
            let mut buffer = [0; ROOM];
            if let TunnResult::WriteToNetwork(data) = peer.tunnel.update_timers(&mut buffer) {
                peer.sent(data, now, actions);
            }
            // WireGuard waits for traffic before it connects. Here the state has to be known before that.
            let open = peer.tunnel.time_since_last_handshake().is_some();
            let due = peer
                .tried
                .is_none_or(|tried| now.duration_since(tried) >= RETRY);
            if (!open || peer.stale) && due {
                peer.stale = false;
                peer.tried = Some(now);
                if let TunnResult::WriteToNetwork(data) =
                    peer.tunnel.format_handshake_initiation(&mut buffer, true)
                {
                    peer.sent(data, now, actions);
                }
            }
        }
    }

    fn renew(&mut self) {
        for peer in &mut self.peers {
            peer.tried = None;
            peer.stale = true;
        }
    }

    fn overhead(&self) -> u16 {
        OVERHEAD
    }

    fn step(&self) -> u16 {
        BLOCK
    }

    fn health(&self, now: Instant) -> Health {
        let state = |peer: &Peer| {
            let silent = peer
                .unanswered
                .is_some_and(|since| now.duration_since(since) >= PATIENCE);
            match (peer.tunnel.time_since_last_handshake(), silent) {
                (Some(_), false) => State::Up,
                (_, true) => State::Lost,
                (None, false) => State::Connecting,
            }
        };
        let states: Vec<State> = self.peers.iter().map(state).collect();
        let state = [State::Up, State::Connecting]
            .into_iter()
            .find(|state| states.contains(state));
        Health {
            state: state.unwrap_or(State::Lost),
            agreed: self
                .peers
                .iter()
                .filter_map(|peer| peer.tunnel.time_since_last_handshake())
                .min(),
        }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        self.peers.iter().map(|peer| peer.server).collect()
    }
}
