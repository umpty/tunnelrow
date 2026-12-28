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
    #[serde(rename = "openvpn")]
    OpenVpn(Box<OpenVpn>),
    L2tp(L2tp),
    FortiGate(FortiGate),
    /// Only for tests: it connects to nothing, asks for a password, and answers by itself.
    #[cfg(feature = "made-up")]
    MadeUp(MadeUp),
}

/// How the messages of `OpenVPN` are hidden from those who do not have the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Hidden {
    /// `tls-auth`: they are signed. The direction is that of the file.
    Signed(Option<bool>),
    /// `tls-crypt`: they are encrypted.
    Encrypted,
    /// `tls-crypt-v2`: they are encrypted with a key of this client alone.
    Own,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Digest {
    #[default]
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// How a packet says that it is not compressed. It never is: that would tell others about what is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Framing {
    Lzo,
    Stub,
    #[serde(rename = "stub-v2")]
    Stub2,
}

/// How the name in a certificate is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    Name,
    /// The name begins with it.
    Prefix,
    /// Everything that the certificate says about its owner.
    Subject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerName {
    pub text: String,
    pub by: By,
}

/// One server of several, and how it is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Remote {
    pub endpoint: Endpoint,
    pub protocol: Protocol,
}

/// What happens to an option of the server that begins with a text. The first that fits decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Accept,
    /// It is not taken over.
    Ignore,
    /// Nobody connects to a server that says this.
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub verdict: Verdict,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "each is one line of a file")]
pub struct OpenVpn {
    /// Servers that lead to the same VPN, in the order in which they are tried.
    pub remotes: Vec<Remote>,
    /// Who vouches for the server, as PEM.
    pub authorities: String,
    /// Fingerprints of the server instead of somebody who vouches for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprints: Vec<Fingerprint>,
    /// Certificates that do not count any more, as PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<String>,
    /// Nothing older than TLS 1.3.
    #[serde(default)]
    pub newest_only: bool,
    /// The certificate of this client, as PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// The name in the certificate of the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<ServerName>,
    /// The certificate has to say that it is one for servers.
    #[serde(default)]
    pub server_only: bool,
    /// It also has to say what its key is for.
    #[serde(default)]
    pub names_usage: bool,
    /// Whether the server wants a user name and password.
    #[serde(default)]
    pub signs_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// A code that is asked together with the password, and what the file says about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<Hidden>,
    #[serde(default)]
    pub digest: Digest,
    /// By the names of `OpenVPN`. Empty for the usual ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ciphers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<Framing>,
    /// Lines of the file in the form in which a server would hand them out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Networks and DNS servers of the server are not taken over.
    #[serde(default)]
    pub own_routes: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<Filter>,
}

impl OpenVpn {
    fn check(&self) -> Result<(), BadProfile> {
        if self.remotes.is_empty() {
            return Err(BadProfile::NoPeer);
        }
        if self.remotes.len() > MOST_PEERS || self.fingerprints.len() > MOST_PEERS {
            return Err(BadProfile::ManyPeers);
        }
        if self.options.len() > MOST_NETWORKS || self.filters.len() > MOST_NETWORKS {
            return Err(BadProfile::ManyNetworks);
        }
        if self.authorities.is_empty() && self.fingerprints.is_empty() {
            return Err(BadProfile::NobodyVouches);
        }
        Ok(())
    }
}

/// The SSL VPN of a `FortiGate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FortiGate {
    pub server: Endpoint,
    /// Empty when the browser signs in.
    #[serde(default)]
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// Signing in happens in the browser.
    #[serde(default)]
    pub browser: bool,
    /// Domains that belong inside, for a server that hands out DNS servers and does not say for what.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<crate::text::Domain>,
    /// The certificate of this client, in PEM. Its key is a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

const LONGEST_USER: usize = 256;
const LONGEST_REALM: usize = 64;
const LONGEST_CERTIFICATE: usize = 1 << 16;

impl FortiGate {
    fn check(&self) -> Result<(), BadProfile> {
        let plain = |text: &str, most: usize| {
            text.chars().count() <= most && !text.chars().any(char::is_control)
        };
        if self.user.is_empty() != self.browser || !plain(&self.user, LONGEST_USER) {
            return Err(BadProfile::User);
        }
        if self
            .realm
            .as_ref()
            .is_some_and(|realm| realm.is_empty() || !plain(realm, LONGEST_REALM))
        {
            return Err(BadProfile::Realm);
        }
        if self.domains.len() > MOST_ADDRESSES {
            return Err(BadProfile::ManyAddresses);
        }
        if self.certificate.as_ref().is_some_and(|text| {
            text.len() > LONGEST_CERTIFICATE
                || !text.contains("-----BEGIN CERTIFICATE-----")
                || text.contains("PRIVATE KEY")
        }) {
            return Err(BadProfile::Certificate);
        }
        Ok(())
    }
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
            Self::OpenVpn(_) => "openvpn",
            Self::L2tp(_) => "l2tp",
            Self::FortiGate(_) => "fortigate",
            #[cfg(feature = "made-up")]
            Self::MadeUp(_) => "made-up",
        }
    }

    pub fn wireguard(&self) -> Option<&WireGuard> {
        match self {
            Self::WireGuard(wireguard) => Some(wireguard),
            _ => None,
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
            Self::OpenVpn(openvpn) => {
                let with = |remote: &Remote| (remote.endpoint.clone(), remote.protocol);
                openvpn.remotes.iter().map(with).collect()
            }
            Self::L2tp(l2tp) => l2tp
                .servers()
                .map(|server| (server, Protocol::Udp))
                .to_vec(),
            Self::FortiGate(fortigate) => vec![(fortigate.server.clone(), Protocol::Tcp)],
            #[cfg(feature = "made-up")]
            Self::MadeUp(_) => Vec::new(),
        }
    }

    /// True when it cannot run through another VPN, so in a chain it can only be the first.
    pub fn only_first(&self) -> bool {
        matches!(self, Self::OpenVpn(openvpn) if openvpn.remotes.iter().all(|remote| remote.protocol == Protocol::Tcp))
    }

    /// True when one server is enough, because each of them leads to the same VPN.
    pub fn has_alternatives(&self) -> bool {
        matches!(self, Self::OpenVpn(_))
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
    /// Domains that have DNS servers of their own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<Names>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
}

/// Domains, and the servers that know them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Names {
    pub domains: Vec<crate::text::Domain>,
    pub dns: Vec<IpAddr>,
}

impl Offer {
    /// Which server is asked about which domain, and about everything else when this VPN carries `everything`.
    pub fn resolvers(&self, everything: bool) -> Vec<(Option<crate::text::Domain>, IpAddr)> {
        let own = (&self.domains, &self.dns);
        let others = self.names.iter().map(|names| (&names.domains, &names.dns));
        let mut resolvers: Vec<_> = others
            .chain([own])
            .flat_map(|(domains, servers)| {
                domains.iter().flat_map(move |domain| {
                    servers
                        .iter()
                        .map(move |server| (Some(domain.clone()), *server))
                })
            })
            .collect();
        if everything {
            resolvers.extend(self.dns.iter().map(|server| (None, *server)));
        }
        resolvers
    }

    /// Refuses what could not work or asks for too much. An offer can come from a hostile server.
    pub fn check(&self) -> Result<(), BadProfile> {
        if self.addresses.is_empty() {
            return Err(BadProfile::NoAddress);
        }
        self.check_promise()
    }

    /// The same for what a file says. The address of its own can come from the server.
    fn check_promise(&self) -> Result<(), BadProfile> {
        let of = |names: &Names| [names.domains.len(), names.dns.len()];
        if [self.addresses.len(), self.dns.len(), self.domains.len()]
            .into_iter()
            .chain([self.names.len()])
            .chain(self.names.iter().flat_map(of))
            .any(|count| count > MOST_ADDRESSES)
        {
            return Err(BadProfile::ManyAddresses);
        }
        let usable = |address: &IpAddr| reachable(*address) && !address.is_loopback();
        let others = self.names.iter().flat_map(|names| &names.dns);
        if !self
            .addresses
            .iter()
            .chain(&self.dns)
            .chain(others)
            .all(usable)
        {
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
    #[error("nothing says how to know the right server")]
    NobodyVouches,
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
    #[error("it needs a user name of at most {LONGEST_USER} characters, or the browser to sign in")]
    Person,
    #[error("a realm has 1 to {LONGEST_REALM} characters")]
    Realm,
    #[error("the certificate has to be in PEM, without its private key")]
    Certificate,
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
            Kind::OpenVpn(openvpn) => openvpn.check()?,
            Kind::L2tp(l2tp) => l2tp.check(&offer)?,
            Kind::FortiGate(fortigate) => fortigate.check()?,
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
            (Kind::OpenVpn(openvpn), Secrets::Texts(texts)) => {
                texts.contains_key(&Purpose::PrivateKey) == openvpn.certificate.is_some()
                    && texts.contains_key(&Purpose::TunnelKey) == openvpn.hidden.is_some()
            }
            (Kind::L2tp(_), Secrets::Texts(texts)) => texts
                .keys()
                .all(|purpose| matches!(purpose, Purpose::SharedSecret | Purpose::Password)),
            (Kind::FortiGate(fortigate), Secrets::Texts(texts)) => {
                texts.contains_key(&Purpose::PrivateKey) == fortigate.certificate.is_some()
                    && !texts.contains_key(&Purpose::SharedSecret)
            }
            (Kind::WireGuard(_), Secrets::Texts(_))
            | (Kind::OpenVpn(_) | Kind::L2tp(_) | Kind::FortiGate(_), Secrets::WireGuard { .. }) => {
                false
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> Offer {
        serde_json::from_str(
            r#"{"addresses":["10.9.0.2"],"networks":["10.9.0.0/16"],"dns":["10.9.0.53"],"domains":["corp.example"],
                "names":[{"domains":["lab.corp.example","one.example"],"dns":["10.9.0.54","10.9.0.55"]}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn each_domain_has_its_own_servers() {
        let asked = |everything| {
            let list = offer().resolvers(everything);
            let name = |domain: Option<crate::text::Domain>| domain.map(String::from);
            list.into_iter()
                .map(|(domain, server)| (name(domain).unwrap_or_default(), server.to_string()))
                .collect::<Vec<_>>()
        };
        let own = |domain: &str, server: &str| (domain.to_owned(), server.to_owned());
        let named = [
            own("lab.corp.example", "10.9.0.54"),
            own("lab.corp.example", "10.9.0.55"),
            own("one.example", "10.9.0.54"),
            own("one.example", "10.9.0.55"),
            own("corp.example", "10.9.0.53"),
        ];
        assert_eq!(asked(false), named);
        assert_eq!(asked(true)[5..], [own("", "10.9.0.53")]);
    }

    #[test]
    fn a_server_cannot_name_too_much_or_a_server_that_cannot_be() {
        assert!(offer().check().is_ok());
        let mut many = offer();
        many.names = vec![Names::default(); MOST_ADDRESSES + 1];
        assert_eq!(many.check(), Err(BadProfile::ManyAddresses));
        let mut long = offer();
        long.names[0].dns = vec!["10.9.0.54".parse().unwrap(); MOST_ADDRESSES + 1];
        assert_eq!(long.check(), Err(BadProfile::ManyAddresses));
        let mut local = offer();
        local.names[0].dns = vec!["127.0.0.1".parse().unwrap()];
        assert_eq!(local.check(), Err(BadProfile::Address));
    }

    fn name() -> Name {
        "work".parse().unwrap()
    }

    fn fortigate(change: impl FnOnce(&mut FortiGate)) -> Result<Profile, BadProfile> {
        let mut settings = FortiGate {
            server: Endpoint::Address(SocketAddr::from(([192, 0, 2, 1], 443))),
            user: "eva".to_owned(),
            realm: None,
            browser: false,
            domains: Vec::new(),
            certificate: None,
        };
        change(&mut settings);
        Profile::new(name(), None, Offer::default(), Kind::FortiGate(settings))
    }

    #[test]
    fn a_fortigate_needs_a_user_or_the_browser() {
        assert!(fortigate(|_| {}).is_ok());
        let user = Err(BadProfile::User);
        assert_eq!(fortigate(|one| one.browser = true), user);
        assert_eq!(fortigate(|one| one.user = "a\nb".to_owned()), user);
        assert_eq!(fortigate(|one| one.user = "a".repeat(257)), user);
        let realm = fortigate(|one| one.realm = Some(String::new()));
        assert_eq!(realm, Err(BadProfile::Realm));
        let key = "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----";
        let certificate = fortigate(|one| one.certificate = Some(key.to_owned()));
        assert_eq!(certificate, Err(BadProfile::Certificate));
    }

    #[test]
    fn a_certificate_and_its_key_belong_together() {
        let texts = |purposes: &[Purpose]| {
            let text = |purpose: &Purpose| (*purpose, SecretText::new("x".to_owned()));
            Secrets::Texts(purposes.iter().map(text).collect())
        };
        let without = fortigate(|_| {}).unwrap();
        assert!(without.fits(&texts(&[Purpose::Password])).is_ok());
        assert!(without.fits(&texts(&[Purpose::PrivateKey])).is_err());
        let pem = "-----BEGIN CERTIFICATE-----".to_owned();
        let with = fortigate(|one| one.certificate = Some(pem)).unwrap();
        assert!(with.fits(&texts(&[Purpose::PrivateKey])).is_ok());
        assert!(with.fits(&texts(&[])).is_err());
    }
}
