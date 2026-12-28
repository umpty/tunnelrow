//! What is known about a VPN, apart from its keys.

use crate::kind::{Fingerprint, Protocol, Purpose};
use crate::l2tp::L2tp;
use crate::text::Name;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub const MOST_PEERS: usize = 64;
pub const MOST_NETWORKS: usize = 4096;
pub const MOST_ADDRESSES: usize = 16;
pub const MOST_VPNS: usize = 1000;

/// A public key of `WireGuard`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey(pub [u8; 32]);

/// A key that is never shown and is wiped when it is dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Zeroizing<String>", into = "Zeroizing<String>")]
pub struct SecretKey(Zeroizing<[u8; 32]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a key is 32 bytes in base64")]
pub struct BadKey;

fn decode(text: &str) -> Result<Zeroizing<[u8; 32]>, BadKey> {
    use base64::Engine;
    let mut bytes = Zeroizing::new([0; 33]);
    let length = base64::engine::general_purpose::STANDARD
        .decode_slice(text, bytes.as_mut_slice())
        .map_err(|_| BadKey)?;
    if length != 32 {
        return Err(BadKey);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes[..32]);
    Ok(key)
}

fn encode(bytes: &[u8; 32]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl TryFrom<String> for PublicKey {
    type Error = BadKey;
    fn try_from(text: String) -> Result<Self, BadKey> {
        let key = *decode(&text)?;
        if key == [0; 32] {
            Err(BadKey)
        } else {
            Ok(Self(key))
        }
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> Self {
        encode(&key.0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&encode(&self.0))
    }
}

impl SecretKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn bytes(&self) -> [u8; 32] {
        *self.0
    }
}

impl TryFrom<Zeroizing<String>> for SecretKey {
    type Error = BadKey;
    fn try_from(text: Zeroizing<String>) -> Result<Self, BadKey> {
        Ok(Self(decode(&text)?))
    }
}

impl From<SecretKey> for Zeroizing<String> {
    fn from(key: SecretKey) -> Self {
        Self::new(encode(&key.0))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("SecretKey(hidden)")
    }
}

/// The server of a VPN, by address or by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Endpoint {
    Address(SocketAddr),
    Name(crate::text::Domain, u16),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadEndpoint {
    #[error("a server is written as name:port or [address]:port")]
    Shape,
    #[error("the address of the server cannot be reached by anybody")]
    Address,
}

pub(crate) fn reachable(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(address) if address.is_broadcast())
}

impl TryFrom<String> for Endpoint {
    type Error = BadEndpoint;
    fn try_from(text: String) -> Result<Self, BadEndpoint> {
        let (host, port) = text.rsplit_once(':').ok_or(BadEndpoint::Shape)?;
        let port: u16 = port.parse().map_err(|_| BadEndpoint::Shape)?;
        if port == 0 {
            return Err(BadEndpoint::Shape);
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        let address = match bare {
            Some(host) => Some(IpAddr::V6(host.parse().map_err(|_| BadEndpoint::Shape)?)),
            None if host.contains(':') => return Err(BadEndpoint::Shape),
            None => host.parse().ok(),
        };
        match address {
            Some(address) if reachable(address) => {
                Ok(Self::Address(SocketAddr::new(address, port)))
            }
            Some(_) => Err(BadEndpoint::Address),
            None => Ok(Self::Name(
                host.parse().map_err(|_| BadEndpoint::Shape)?,
                port,
            )),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(out),
            Self::Name(name, port) => write!(out, "{name}:{port}"),
        }
    }
}

impl From<Endpoint> for String {
    fn from(endpoint: Endpoint) -> Self {
        endpoint.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub public_key: PublicKey,
    pub endpoint: Endpoint,
    pub networks: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuard {
    pub peers: Vec<Peer>,
}

/// How a VPN is spoken to. How to add one is in `docs/architecture.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[serde(rename = "wireguard")]
    WireGuard(WireGuard),
    L2tp(L2tp),
    /// Only for tests: it connects to nothing, asks for a password, and answers by itself.
    #[cfg(feature = "made-up")]
    MadeUp(MadeUp),
}

#[cfg(feature = "made-up")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MadeUp {
    pub user: String,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::WireGuard(_) => "wireguard",
            Self::L2tp(_) => "l2tp",
            #[cfg(feature = "made-up")]
            Self::MadeUp(_) => "made-up",
        }
    }

    pub fn wireguard(&self) -> Option<&WireGuard> {
        match self {
            Self::WireGuard(wireguard) => Some(wireguard),
            Self::L2tp(_) => None,
            #[cfg(feature = "made-up")]
            Self::MadeUp(_) => None,
        }
    }

    /// The servers of the profile, in an order that never changes. The service looks up their names.
    pub fn servers(&self) -> Vec<(Endpoint, Protocol)> {
        match self {
            Self::WireGuard(wireguard) => wireguard
                .peers
                .iter()
                .map(|peer| (peer.endpoint.clone(), Protocol::Udp))
                .collect(),
            Self::L2tp(l2tp) => l2tp
                .servers()
                .map(|server| (server, Protocol::Udp))
                .to_vec(),
            #[cfg(feature = "made-up")]
            Self::MadeUp(_) => Vec::new(),
        }
    }

    /// True when the profile holds what the VPN hands out. For the others it comes with connecting.
    pub fn knows_offer(&self) -> bool {
        matches!(self, Self::WireGuard(_))
    }
}

/// What a VPN hands out. Some kinds know it from their file, others only once connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub addresses: Vec<IpAddr>,
    pub networks: Vec<IpNet>,
    /// Parts of its own networks that it does not carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<IpNet>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    #[serde(default)]
    pub domains: Vec<crate::text::Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
}

impl Offer {
    /// Refuses what could not work or asks for too much. An offer can come from a hostile server.
    pub fn check(&self) -> Result<(), BadProfile> {
        if self.addresses.is_empty() {
            return Err(BadProfile::NoAddress);
        }
        self.check_promise()
    }

    /// The same for what is known before a VPN has an address. Its networks are guarded from the first moment.
    fn check_promise(&self) -> Result<(), BadProfile> {
        if [self.addresses.len(), self.dns.len(), self.domains.len()]
            .iter()
            .any(|count| *count > MOST_ADDRESSES)
        {
            return Err(BadProfile::ManyAddresses);
        }
        let usable = |address: &IpAddr| reachable(*address) && !address.is_loopback();
        if !self.addresses.iter().chain(&self.dns).all(usable) {
            return Err(BadProfile::Address);
        }
        if self.networks.len() > MOST_NETWORKS || self.excluded.len() > MOST_NETWORKS {
            return Err(BadProfile::ManyNetworks);
        }
        // A server that lets nearly everything out is no VPN that somebody would want.
        if [false, true]
            .iter()
            .any(|six| crate::plan::most_of(&self.excluded, *six))
        {
            return Err(BadProfile::Excluded);
        }
        let least = if self.address(true).is_some() {
            1280
        } else {
            576
        };
        if self.mtu.is_some_and(|mtu| !(least..=9000).contains(&mtu)) {
            return Err(BadProfile::Mtu);
        }
        Ok(())
    }

    /// A server that names no DNS server any more cannot send the questions into the open: they still go to the ones
    /// from before. True when that is so.
    pub fn hold_dns(&mut self, before: &Self) -> bool {
        let held = self.dns.is_empty() && !before.dns.is_empty();
        if held {
            self.dns.clone_from(&before.dns);
        }
        held
    }

    pub fn address(&self, six: bool) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|address| address.is_ipv6() == six)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Unchecked")]
pub struct Profile {
    pub name: Name,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<Name>,
    /// What the file says that the VPN hands out. Empty for a kind that only tells it once connected.
    pub offer: Offer,
    pub kind: Kind,
    /// Certificates of servers that the user trusts, although nobody vouches for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted: Vec<Fingerprint>,
}

/// The keys that belong to a profile, kept apart from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Secrets {
    WireGuard {
        private_key: SecretKey,
        /// One place for each server, in the order of the profile.
        shared_keys: Vec<Option<SecretKey>>,
    },
    /// For all other kinds: the texts that the user wants to be kept. What is not here is asked for.
    Texts(BTreeMap<Purpose, SecretText>),
}

/// A secret in words. It never shows and is wiped when it is dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("SecretText(hidden)")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    name: Name,
    #[serde(default)]
    group: Option<Name>,
    offer: Offer,
    kind: Kind,
    #[serde(default)]
    trusted: Vec<Fingerprint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadProfile {
    #[error("it has no address of its own")]
    NoAddress,
    #[error("it has more than {MOST_ADDRESSES} addresses, DNS servers or domains")]
    ManyAddresses,
    #[error("an address of its own or of a DNS server cannot be used")]
    Address,
    #[error("it names no server")]
    NoPeer,
    #[error("it has more than {MOST_PEERS} servers")]
    ManyPeers,
    #[error("two servers have the same public key")]
    SamePeer,
    #[error("it has more than {MOST_NETWORKS} networks")]
    ManyNetworks,
    #[error("it lets most of the traffic out in the open")]
    Excluded,
    #[error("the largest packet has to be between 576 and 9000 bytes, and at least 1280 with IPv6")]
    Mtu,
    #[error("the user name or its own name is empty, too long or has hidden characters")]
    User,
    #[error("it names no network that goes through it")]
    NoNetwork,
    #[error("its keys do not belong to it")]
    Keys,
}

impl TryFrom<Unchecked> for Profile {
    type Error = BadProfile;
    fn try_from(raw: Unchecked) -> Result<Self, BadProfile> {
        if raw.trusted.len() > MOST_ADDRESSES {
            return Err(BadProfile::ManyAddresses);
        }
        Ok(Self {
            trusted: raw.trusted,
            ..Self::new(raw.name, raw.group, raw.offer, raw.kind)?
        })
    }
}

impl Profile {
    /// Puts a profile together, and refuses one that could not work or asks for too much.
    pub fn new(
        name: Name,
        group: Option<Name>,
        offer: Offer,
        kind: Kind,
    ) -> Result<Self, BadProfile> {
        if kind.knows_offer() {
            offer.check()?;
        } else {
            offer.check_promise()?;
        }
        match &kind {
            Kind::WireGuard(wireguard) => wireguard.check()?,
            Kind::L2tp(l2tp) => l2tp.check(&offer)?,
            #[cfg(feature = "made-up")]
            Kind::MadeUp(_) => {}
        }
        Ok(Self {
            name,
            group,
            offer,
            kind,
            trusted: Vec::new(),
        })
    }

    pub fn fits(&self, secrets: &Secrets) -> Result<(), BadProfile> {
        let right = match (&self.kind, secrets) {
            (Kind::WireGuard(wireguard), Secrets::WireGuard { shared_keys, .. }) => {
                shared_keys.len() == wireguard.peers.len()
            }
            (Kind::L2tp(_), Secrets::Texts(texts)) => texts
                .keys()
                .all(|purpose| matches!(purpose, Purpose::SharedSecret | Purpose::Password)),
            (Kind::WireGuard(_), Secrets::Texts(_))
            | (Kind::L2tp(_), Secrets::WireGuard { .. }) => false,
            #[cfg(feature = "made-up")]
            (Kind::MadeUp(_), secrets) => matches!(secrets, Secrets::Texts(_)),
        };
        if right { Ok(()) } else { Err(BadProfile::Keys) }
    }
}

impl WireGuard {
    fn check(&self) -> Result<(), BadProfile> {
        if self.peers.is_empty() {
            return Err(BadProfile::NoPeer);
        }
        if self.peers.len() > MOST_PEERS {
            return Err(BadProfile::ManyPeers);
        }
        for (at, peer) in self.peers.iter().enumerate() {
            if self.peers[..at]
                .iter()
                .any(|other| other.public_key == peer.public_key)
            {
                return Err(BadProfile::SamePeer);
            }
        }
        if self
            .peers
            .iter()
            .map(|peer| peer.networks.len())
            .sum::<usize>()
            > MOST_NETWORKS
        {
            return Err(BadProfile::ManyNetworks);
        }
        Ok(())
    }
}
