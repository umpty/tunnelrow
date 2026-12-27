//! What is known about a VPN, apart from its keys.

use crate::text::Name;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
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

/// How a VPN is spoken to. A new kind is a new adapter and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    WireGuard(WireGuard),
}

/// What a VPN hands out. Some kinds know it from their file, others only once connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub addresses: Vec<IpAddr>,
    pub networks: Vec<IpNet>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    #[serde(default)]
    pub domains: Vec<crate::text::Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
}

impl Offer {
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
    pub offer: Offer,
    pub kind: Kind,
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    name: Name,
    #[serde(default)]
    group: Option<Name>,
    offer: Offer,
    kind: Kind,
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
    #[error("the largest packet has to be between 576 and 9000 bytes, and at least 1280 with IPv6")]
    Mtu,
    #[error("its keys do not belong to it")]
    Keys,
}

impl TryFrom<Unchecked> for Profile {
    type Error = BadProfile;
    fn try_from(raw: Unchecked) -> Result<Self, BadProfile> {
        Self::new(raw.name, raw.group, raw.offer, raw.kind)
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
        let Kind::WireGuard(wireguard) = &kind;
        if offer.addresses.is_empty() {
            return Err(BadProfile::NoAddress);
        }
        if [offer.addresses.len(), offer.dns.len(), offer.domains.len()]
            .iter()
            .any(|count| *count > MOST_ADDRESSES)
        {
            return Err(BadProfile::ManyAddresses);
        }
        let usable = |address: &IpAddr| reachable(*address) && !address.is_loopback();
        if !offer.addresses.iter().chain(&offer.dns).all(usable) {
            return Err(BadProfile::Address);
        }
        if wireguard.peers.is_empty() {
            return Err(BadProfile::NoPeer);
        }
        if wireguard.peers.len() > MOST_PEERS {
            return Err(BadProfile::ManyPeers);
        }
        for (at, peer) in wireguard.peers.iter().enumerate() {
            if wireguard.peers[..at]
                .iter()
                .any(|other| other.public_key == peer.public_key)
            {
                return Err(BadProfile::SamePeer);
            }
        }
        if wireguard
            .peers
            .iter()
            .map(|peer| peer.networks.len())
            .sum::<usize>()
            > MOST_NETWORKS
            || offer.networks.len() > MOST_NETWORKS
        {
            return Err(BadProfile::ManyNetworks);
        }
        let least = if offer.address(true).is_some() {
            1280
        } else {
            576
        };
        if offer.mtu.is_some_and(|mtu| !(least..=9000).contains(&mtu)) {
            return Err(BadProfile::Mtu);
        }
        Ok(Self {
            name,
            group,
            offer,
            kind,
        })
    }

    pub fn fits(&self, secrets: &Secrets) -> Result<(), BadProfile> {
        let (Kind::WireGuard(wireguard), Secrets::WireGuard { shared_keys, .. }) =
            (&self.kind, secrets);
        if shared_keys.len() == wireguard.peers.len() {
            Ok(())
        } else {
            Err(BadProfile::Keys)
        }
    }
}
