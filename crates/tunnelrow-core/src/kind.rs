//! A kind of VPN whose protocol runs outside the router: in threads of its own, in a library, or in another program.
//!
//! The service starts a [`Driver`] and gets something that is [`Running`]. Packets go in through that, and everything
//! else comes back as [`News`]. A driver never touches routes, the DNS or the firewall, and never tries again by
//! itself what needed the user: a wrong password that is repeated locks an account.

use crate::adapter::{Action, Adapter, Health, State};
use crate::profile::{Offer, Profile, SecretText, Secrets};
use crate::text::Domain;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LONGEST_TEXT: usize = 2000;
const LONGEST_REASON: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
    /// Packets of `IPsec` without UDP around them. The port of such a server is 0.
    Esp,
}

/// Where a VPN connects to, outside all VPNs. The firewall lets nothing else through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Server {
    pub address: SocketAddr,
    pub protocol: Protocol,
}

/// The SHA-256 of a certificate, as people compare it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fingerprint(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a fingerprint is 64 digits and letters from a to f")]
pub struct BadFingerprint;

impl TryFrom<String> for Fingerprint {
    type Error = BadFingerprint;
    fn try_from(text: String) -> Result<Self, BadFingerprint> {
        let plain: String = text.chars().filter(|character| *character != ':').collect();
        if plain.len() == 64 && plain.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            Ok(Self(plain.to_ascii_lowercase()))
        } else {
            Err(BadFingerprint)
        }
    }
}

impl From<Fingerprint> for String {
    fn from(fingerprint: Fingerprint) -> Self {
        fingerprint.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

/// What is known about a server and the texts for it, over every start. Only the user makes that undone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    /// The server proved that it knows the password.
    #[serde(default)]
    pub mutual: bool,
    /// The texts that the server refused the last time. They are not used by themselves.
    #[serde(default)]
    pub refused: std::collections::BTreeSet<Purpose>,
    /// The texts that went out and did not work so far. Switching the VPN on again does not change that, unlike with
    /// the refused ones: only an answer of the user that works does.
    #[serde(default)]
    pub sent: std::collections::BTreeSet<Purpose>,
}

impl Known {
    /// The user switched it on, and wants the texts that are kept to be used. One without an answer is not.
    pub fn switched_on(&mut self) {
        self.refused.clear();
    }

    /// The server took this text.
    pub fn worked(&mut self, purpose: Purpose) {
        self.refused.remove(&purpose);
        self.sent.remove(&purpose);
    }
}

/// Which text of the user is asked for. A text that is kept is found again under this name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// The name of the user, when the file does not say it. The only one that is shown while it is typed.
    User,
    Password,
    SharedSecret,
    /// For a private key.
    Passphrase,
    /// The private key of a certificate, which comes with the file and is never asked for.
    PrivateKey,
    /// A key that hides the connection itself, also from the file.
    TunnelKey,
}

/// What a VPN wants to know from the user while it connects. Text of the server is shown and never believed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Question {
    /// A secret that may be kept.
    Text {
        purpose: Purpose,
        user: Option<String>,
        /// Why it is asked again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// A code that works once, with what the server says about it.
    Code {
        text: String,
        /// Why it is asked again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Whether this is really the server. `problem` is why nobody vouches for it.
    Certificate {
        fingerprint: Fingerprint,
        subject: String,
        issuer: String,
        problem: String,
    },
    /// Signing in happens in the browser of the user. Always an address that starts with `https://`.
    Browser { address: String },
    /// The server wants more than before. Only the service asks this, while the VPN goes on without it: whether names
    /// under these domains may be looked up at the server, and whether these networks may go directly from now on.
    Change {
        domains: Vec<Domain>,
        /// Networks that another VPN for everything carries, and that this server wants for itself. The first of them.
        #[serde(default)]
        wants: Vec<IpNet>,
        #[serde(default)]
        wants_in_all: usize,
        /// The first of them. `in_all` says how many there are.
        networks: Vec<IpNet>,
        in_all: usize,
        /// Names under these are not looked up at the server any more.
        gone: Vec<Domain>,
        /// Whether names may be looked up in the open, because the server names nobody for that any more.
        names: bool,
    },
}

impl Question {
    /// What was wrong with the last answer.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Text { reason, .. } | Self::Code { reason, .. } => reason.as_deref(),
            _ => None,
        }
    }

    /// Cuts what a server says to a length that can be shown, and refuses an address that is not one of the web.
    pub fn checked(self) -> Result<Self, &'static str> {
        let short = |text: String| -> String { text.chars().take(LONGEST_TEXT).collect() };
        Ok(match self {
            Self::Text {
                purpose,
                user,
                reason,
            } => Self::Text {
                purpose,
                user: user.map(short),
                reason: reason.map(short),
            },
            Self::Code { text, reason } => Self::Code {
                text: short(text),
                reason: reason.map(short),
            },
            Self::Certificate {
                fingerprint,
                subject,
                issuer,
                problem,
            } => Self::Certificate {
                fingerprint,
                subject: short(subject),
                issuer: short(issuer),
                problem: short(problem),
            },
            Self::Change { .. } => return Err("the server asks what only this machine may ask"),
            Self::Browser { address } => {
                let plain = address.len() <= LONGEST_TEXT
                    && address.bytes().all(|byte| byte.is_ascii_graphic());
                if !plain || !address.starts_with("https://") {
                    return Err(
                        "the server wants an address to be opened that is not one of the web",
                    );
                }
                Self::Browser { address }
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    /// For a text or a code. It is only kept when the user wants that, and only after it worked.
    Text {
        text: SecretText,
        keep: bool,
    },
    /// The certificate is right. It is remembered in the profile.
    Trust {},
    /// The browser was opened.
    Opened {},
    /// The change is fine.
    Agree {},
    Cancel {},
}

/// What a driver tells the service. In any order and as often as needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum News {
    /// A packet came out of the VPN.
    Packet(Vec<u8>),
    /// It is connected, and this is what it hands out. Again with every change, such as after connecting anew.
    Offer(Offer),
    /// It connects, for the first time or again, without needing anybody.
    Connecting,
    /// The server does not answer, or what it says cannot be used. The driver goes on trying.
    Lost { reason: Option<String> },
    /// It waits for the user. One question at a time, a new one takes the place of the last.
    Ask(Question),
    /// How the server called itself when it proved who it is.
    Server { name: String },
    /// The server refused this text, so it is not kept any longer. The driver asks for a new one, or ends.
    Refused(Purpose),
    /// The server refused this text, which worked before. It stays kept, and is only used again when the user wants that.
    Doubted(Purpose),
    /// The server took this text. Whatever was known against it is over.
    Worked(Purpose),
    /// The server proved that it knows the password too. It has to do that every time from now on.
    Mutual,
    /// It is over, and nothing more comes from this driver. Only the user starts it again.
    Ended { reason: String },
}

impl News {
    /// Cuts the text of a server to a length that can be shown.
    #[must_use]
    pub fn checked(self) -> Self {
        let short = |text: String| -> String { text.chars().take(LONGEST_REASON).collect() };
        match self {
            Self::Lost { reason } => Self::Lost {
                reason: reason.map(short),
            },
            Self::Ended { reason } => Self::Ended {
                reason: short(reason),
            },
            Self::Server { name } => Self::Server { name: short(name) },
            other => other,
        }
    }
}

/// Hands news to the service. False when nobody listens any more, and then the driver stops.
#[derive(Clone)]
pub struct Teller(Arc<dyn Fn(News) -> bool + Send + Sync>);

impl Teller {
    pub fn new(tell: impl Fn(News) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(tell))
    }

    pub fn tell(&self, news: News) -> bool {
        (self.0)(news)
    }
}

/// Connections that go around our own routes. The firewall lets a server through from the moment that it is asked for.
///
/// None of these may be called inside [`Driver::start`], because the service answers them itself.
/// In a chain they will lead into the VPN before it. Until that is built, the service refuses such a chain.
pub trait Outside: Send + Sync {
    fn udp(&self, server: SocketAddr) -> std::io::Result<UdpSocket>;
    fn tcp(&self, server: SocketAddr, patience: Duration) -> std::io::Result<TcpStream>;
    /// A socket that goes the same way as `tcp` and is not connected yet, for a last word after this let go. The server
    /// has to be one that was opened before. There is none for a VPN that is hidden.
    #[cfg(unix)]
    fn later(&self, server: SocketAddr) -> std::io::Result<std::os::fd::OwnedFd>;
    /// Writes down that this text goes out now, and comes back once that is done. After a new start the text is not used
    /// by itself, unless [`News::Worked`] came. When this fails, it must not go out.
    fn sending(&self, purpose: Purpose) -> std::io::Result<()>;
    /// Looks up a name in the network of this machine. For a server that sends on to another one.
    fn look_up(&self, name: &Domain) -> std::io::Result<Vec<IpAddr>>;
}

/// Everything that a VPN starts with.
pub struct Start {
    pub profile: Profile,
    /// The texts that were kept. `None` when nothing is.
    pub secrets: Option<Secrets>,
    pub known: Known,
    /// The servers of the profile, looked up, in its order.
    pub servers: Vec<SocketAddr>,
    /// The largest packet of the network that this machine is in.
    pub mtu: u16,
    /// It runs through another VPN, so nobody outside may see its servers. When it is dropped, that other one can be gone
    /// a moment later, and then no connection may be left that the system still sends something for.
    pub hidden: bool,
    pub outside: Arc<dyn Outside>,
    pub news: Teller,
}

pub trait Driver: Send + Sync {
    /// Starts connecting and returns at once. What takes time happens in threads of the driver.
    fn start(&self, start: Start) -> Result<Box<dyn Running>, String>;
}

/// A VPN that connects or is connected. Dropping it stops it, with every process and thread that belongs to it.
pub trait Running: Send {
    /// Takes a packet for the VPN. It never waits: what does not fit is dropped, as on any network.
    fn packet(&mut self, packet: &[u8]);
    /// Takes the answer to the last question.
    fn answer(&mut self, answer: Answer);
    /// The machine slept or has another network. Connections from before may be dead.
    fn renew(&mut self);
}

/// The side of such a kind that hangs on the router.
pub struct Remote {
    state: State,
    since: Option<Instant>,
}

impl Default for Remote {
    fn default() -> Self {
        Self {
            state: State::Connecting,
            since: None,
        }
    }
}

impl Adapter for Remote {
    fn outbound(
        &mut self,
        packet: &[u8],
        _: IpAddr,
        _: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        // Before it is connected there is no address to send from, so the packet would be wrong.
        if self.state == State::Up {
            actions.push(Action::Hand(packet.to_vec()));
        }
        true
    }

    fn inbound(&mut self, _: &[u8], _: SocketAddr, _: Instant, _: &mut Vec<Action>) {}

    fn tick(&mut self, _: Instant, _: &mut Vec<Action>) {}

    fn renew(&mut self) {}

    fn overhead(&self) -> u16 {
        0
    }

    fn step(&self) -> u16 {
        1
    }

    fn health(&self, now: Instant) -> Health {
        Health {
            state: self.state,
            agreed: self.since.map(|since| now.duration_since(since)),
        }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        Vec::new()
    }

    fn set_state(&mut self, state: State, now: Instant) {
        self.state = state;
        self.since = (state == State::Up).then_some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_written_in_one_way() {
        let text = "AB:".repeat(31) + "ab";
        let fingerprint = Fingerprint::try_from(text).unwrap();
        assert_eq!(fingerprint.to_string(), "ab".repeat(32));
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            assert!(Fingerprint::try_from(bad.to_owned()).is_err());
        }
    }

    #[test]
    fn only_an_address_of_the_web_is_opened() {
        let open = |address: &str| {
            Question::Browser {
                address: address.to_owned(),
            }
            .checked()
            .is_ok()
        };
        assert!(open("https://sso.example.com/login?x=1"));
        for bad in [
            "http://a.example",
            "file:///etc/passwd",
            "https://a\n.example",
            "javascript:alert(1)",
            "",
        ] {
            assert!(!open(bad), "{bad}");
        }
    }

    #[test]
    fn only_a_text_that_works_may_go_out_by_itself_again() {
        let mut known = Known::default();
        known.sent.insert(Purpose::Password);
        known.sent.insert(Purpose::Passphrase);
        known.refused.insert(Purpose::Password);
        known.switched_on();
        assert!(known.refused.is_empty());
        assert!(known.sent.contains(&Purpose::Password));
        known.refused.insert(Purpose::Password);
        known.worked(Purpose::Password);
        assert!(known.refused.is_empty());
        assert_eq!(known.sent, [Purpose::Passphrase].into());
    }

    #[test]
    fn text_of_a_server_has_an_end() {
        let Ok(Question::Code { text, .. }) = (Question::Code {
            text: "x".repeat(LONGEST_TEXT * 2),
            reason: None,
        })
        .checked() else {
            panic!("a code")
        };
        assert_eq!(text.len(), LONGEST_TEXT);
        let long = "x".repeat(LONGEST_REASON * 2);
        let lost = News::Lost {
            reason: Some(long.clone()),
        };
        for news in [lost, News::Ended { reason: long }] {
            match news.checked() {
                News::Lost {
                    reason: Some(reason),
                }
                | News::Ended { reason } => assert_eq!(reason.len(), LONGEST_REASON),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(News::Connecting.checked(), News::Connecting);
    }
}
