//! One VPN from being switched on until it is switched off: signing in, connecting, and connecting again.

use crate::channel::{
    CONTROL, Channel, Hello, RESET_CLIENT, RESET_CLIENT_OWN, RESET_SERVER, SOFT_RESET,
};
use crate::data::{self, Cipher, Keys, frame, unframe};
use crate::import::words;
use crate::push::Pushed;
use crate::trust::{self, BadCertificate};
use crate::wrap::{HEAD, Wrap};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tunnelrow_core::adapter::{Action, Adapter, Health, State};
use tunnelrow_core::kind::{Answer, News, Protocol, Purpose, Question};
use tunnelrow_core::profile::{OpenVpn, SecretText, Verdict};
use zeroize::Zeroizing;

pub(crate) const PING: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
/// Tells the server that this client leaves.
const BYE: [u8; 17] = [
    0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
    6,
];
/// For each server until the next one is tried.
const PATIENCE: Duration = Duration::from_secs(20);
const USUAL_PING: Duration = Duration::from_secs(10);
const USUAL_RESTART: Duration = Duration::from_secs(60);
const RENEW: Duration = Duration::from_mins(50);
const ASK_AGAIN: Duration = Duration::from_secs(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// How often a password goes out without an answer to it.
const MOST_TRIES: u32 = 3;
/// What this client can do, as the bits of `OpenVPN`: numbers of peers, being sent options without asking, keys from
/// TLS, waiting for the user, and the newer option for the DNS.
const ABLE: u32 = 1 << 1 | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 6 | 1 << 11;

/// Everything that a VPN starts with.
pub struct Start<'a> {
    pub profile: &'a OpenVpn,
    pub texts: &'a BTreeMap<Purpose, SecretText>,
    pub servers: Vec<(SocketAddr, Protocol)>,
}

struct Connection {
    server: SocketAddr,
    over_tcp: bool,
    wrap: Wrap,
    seconds: u32,
    own: [u8; 8],
    remote: Option<[u8; 8]>,
    channels: Vec<Channel>,
    /// The newest is first. The one before it still opens packets that were on their way.
    keys: Vec<(u8, Keys)>,
    pushed: Option<Pushed>,
    got: Pushed,
    asked: Option<Instant>,
    until: Instant,
    heard: Instant,
    said: Instant,
    signed: bool,
}

enum Stage {
    Asks,
    Tries(Box<Connection>),
    Pauses(Instant),
    Over,
}

/// Which question the user has before them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Text(Purpose),
    Code,
    /// The server asked it while it waits.
    Reply,
    Browser,
}

pub struct Session {
    profile: OpenVpn,
    /// Made once everything for it is known.
    config: Option<Arc<rustls::ClientConfig>>,
    private_key: Option<SecretText>,
    passphrase: Option<SecretText>,
    tunnel_key: Option<SecretText>,
    servers: Vec<(SocketAddr, Protocol)>,
    at: usize,
    failures: u32,
    user: Option<String>,
    password: Option<SecretText>,
    code: Option<SecretText>,
    /// The number of a question that the server asked before, for the answer to it.
    challenge: Option<String>,
    token: Option<SecretText>,
    tries: u32,
    asked: Option<Asked>,
    stage: Stage,
    worked: bool,
    cipher: Option<Cipher>,
    /// Why it asks once more.
    why: Option<String>,
}

enum Trouble {
    /// The next server, or the same one after a while.
    Again,
    /// The same, and the user can see why. Somebody on the way can cause any of these, so none of them is the end.
    Next(String),
    /// Nothing but the user helps.
    Over(String),
    /// The server did not take the user.
    Refused(String),
}

/// What a server says about a refusal, behind a sentence of ours.
fn because(told: &str) -> String {
    let told = tunnelrow_core::text::shown(told.trim());
    if told.is_empty() {
        return told;
    }
    format!(": {told}")
}

/// Reads `[backoff 5,advance no]:reason`. A server cannot keep the user waiting for longer than an hour that way.
fn later(rest: &str) -> (Duration, &str) {
    let inside = rest.strip_prefix('[').and_then(|rest| rest.split_once(']'));
    let (flags, told) = inside.unwrap_or(("", rest));
    let wait = flags
        .split(',')
        .find_map(|flag| flag.trim().strip_prefix("backoff ")?.trim().parse().ok());
    let wait = Duration::from_secs(wait.unwrap_or(0)).min(Duration::from_hours(1));
    (wait, told.trim_start_matches(':'))
}

/// Where a connection stopped that nobody answers.
fn silence(connection: &Connection, is_hidden: bool) -> String {
    let what = if connection.remote.is_some() {
        return "the server answers, and then says nothing more".to_owned();
    } else if is_hidden {
        "Is its address right, and is the key in <tls-auth> or <tls-crypt> still the one of the server?"
    } else {
        "Is its address right, and is it one that wants no key in <tls-auth> or <tls-crypt>?"
    };
    format!("the server does not answer. {what}")
}

fn text(secret: Option<&SecretText>) -> &str {
    secret.map_or("", SecretText::text)
}

impl Session {
    pub fn new(start: Start<'_>) -> Result<Self, String> {
        let tunnel_key = start.texts.get(&Purpose::TunnelKey).cloned();
        let hidden = start
            .profile
            .hidden
            .zip(tunnel_key.as_ref().map(SecretText::text));
        if Wrap::new(hidden, start.profile.digest).is_none() {
            return Err("the key that hides the connection cannot be read".to_owned());
        }
        let user = start
            .texts
            .get(&Purpose::User)
            .map(|user| user.text().to_owned());
        Ok(Self {
            config: None,
            private_key: start.texts.get(&Purpose::PrivateKey).cloned(),
            passphrase: start.texts.get(&Purpose::Passphrase).cloned(),
            tunnel_key,
            servers: start.servers,
            at: 0,
            failures: 0,
            user: start.profile.user.clone().or(user),
            password: start.texts.get(&Purpose::Password).cloned(),
            code: None,
            challenge: None,
            token: None,
            tries: 0,
            asked: None,
            stage: Stage::Pauses(Instant::now()),
            worked: false,
            cipher: None,
            why: None,
            profile: start.profile.clone(),
        })
    }

    /// What has to be known before connecting, if anything is missing.
    fn missing(&self) -> Option<(Asked, Question)> {
        let locked = self
            .private_key
            .as_ref()
            .is_some_and(|key| trust::is_locked(key.text()));
        if locked && self.passphrase.is_none() {
            let (purpose, user, reason) = (Purpose::Passphrase, None, self.why.clone());
            return Some((
                Asked::Text(purpose),
                Question::Text {
                    purpose,
                    user,
                    reason,
                },
            ));
        }
        if !self.profile.signs_in || self.token.is_some() {
            return None;
        }
        let ask = |purpose| {
            let user = self.user.clone().filter(|_| purpose != Purpose::User);
            let reason = self.why.clone();
            Some((
                Asked::Text(purpose),
                Question::Text {
                    purpose,
                    user,
                    reason,
                },
            ))
        };
        if self.user.is_none() {
            return ask(Purpose::User);
        }
        if self.challenge.is_none() && self.password.is_none() {
            return ask(Purpose::Password);
        }
        match &self.profile.code {
            Some(told) if self.code.is_none() => Some((
                Asked::Code,
                Question::Code {
                    text: told.clone(),
                    reason: None,
                },
            )),
            _ => None,
        }
    }

    /// The password as the server wants it, which can have a code in it.
    fn secret(&self) -> Zeroizing<String> {
        let (password, code) = (text(self.password.as_ref()), text(self.code.as_ref()));
        Zeroizing::new(if let Some(token) = &self.token {
            token.text().to_owned()
        } else if let Some(number) = &self.challenge {
            format!("CRV1::{number}::{code}")
        } else if self.profile.code.is_some() {
            format!(
                "SCRV1:{}:{}",
                STANDARD.encode(password),
                STANDARD.encode(code)
            )
        } else {
            password.to_owned()
        })
    }

    fn ask(&mut self, asked: Asked, question: Question, actions: &mut Vec<Action>) {
        self.asked = Some(asked);
        actions.push(Action::Tell(News::Ask(question)));
    }

    fn end(&mut self, reason: String, actions: &mut Vec<Action>) {
        self.stage = Stage::Over;
        self.asked = None;
        actions.push(Action::Tell(News::Ended { reason }));
    }

    fn begin(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if let Some((asked, question)) = self.missing() {
            self.stage = Stage::Asks;
            return self.ask(asked, question, actions);
        }
        if self.tries >= MOST_TRIES {
            return self.end(
                "the server gives no answer to the password".to_owned(),
                actions,
            );
        }
        if self.config.is_none() {
            let private = self.private_key.as_ref().map(SecretText::text);
            let private = private.map(|key| (key, self.passphrase.as_ref().map(SecretText::text)));
            match trust::config(&self.profile, private) {
                Ok(config) => self.config = Some(config),
                Err(BadCertificate::Passphrase) => {
                    self.passphrase = None;
                    self.why = Some(BadCertificate::Passphrase.to_string());
                    actions.push(Action::Tell(News::Refused(Purpose::Passphrase)));
                    return self.begin(now, actions);
                }
                Err(error) => return self.end(error.to_string(), actions),
            }
        }
        let made = self.connect(now);
        match made {
            Ok(connection) => {
                self.stage = Stage::Tries(Box::new(connection));
                self.flush(now, actions);
            }
            Err(reason) => self.end(reason, actions),
        }
    }

    fn connect(&self, now: Instant) -> Result<Connection, String> {
        let config = self.config.as_ref().ok_or("its certificates are gone")?;
        let server = self.servers.get(self.at % self.servers.len().max(1));
        let (server, protocol) = *server.ok_or("it has no server")?;
        let hidden = self
            .profile
            .hidden
            .zip(self.tunnel_key.as_ref().map(SecretText::text));
        let wrap = Wrap::new(hidden, self.profile.digest).ok_or("the key cannot be read")?;
        let opening = if wrap.sealed().is_some() {
            RESET_CLIENT_OWN
        } else {
            RESET_CLIENT
        };
        let mut own = [0; 8];
        SystemRandom::new()
            .fill(&mut own)
            .map_err(|_| "the system gives no random numbers")?;
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        Ok(Connection {
            server,
            over_tcp: protocol == Protocol::Tcp,
            wrap,
            seconds: u32::try_from(since.unwrap_or_default().as_secs()).unwrap_or(u32::MAX),
            own,
            remote: None,
            channels: vec![Channel::new(config, 0, opening, now)?],
            keys: Vec::new(),
            pushed: None,
            got: Pushed::default(),
            asked: None,
            until: now + PATIENCE,
            heard: now,
            said: now,
            signed: false,
        })
    }

    fn ciphers(&self) -> Vec<Cipher> {
        if self.profile.ciphers.is_empty() {
            return data::USUAL.to_vec();
        }
        self.profile
            .ciphers
            .iter()
            .filter_map(|name| Cipher::named(name))
            .collect()
    }

    fn is_over_tcp(&self) -> bool {
        matches!(&self.stage, Stage::Tries(connection) if connection.over_tcp)
    }

    fn told(&self) -> (String, String) {
        let ciphers: Vec<&str> = self.ciphers().iter().map(|cipher| cipher.name()).collect();
        let first = ciphers.first().copied().unwrap_or("AES-256-GCM");
        let bits: String = first
            .chars()
            .skip(4)
            .take_while(char::is_ascii_digit)
            .collect();
        let protocol = if self.is_over_tcp() {
            "TCPv4_CLIENT"
        } else {
            "UDPv4"
        };
        let digest = if first.ends_with("CBC") {
            match self.profile.digest {
                tunnelrow_core::profile::Digest::Sha1 => "SHA1",
                tunnelrow_core::profile::Digest::Sha256 => "SHA256",
                tunnelrow_core::profile::Digest::Sha384 => "SHA384",
                tunnelrow_core::profile::Digest::Sha512 => "SHA512",
            }
        } else {
            "[null-digest]"
        };
        let options = format!(
            "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto {protocol},cipher {first},auth {digest},keysize {},key-method 2,tls-client",
            if bits.is_empty() { "256" } else { &bits }
        );
        let system = if cfg!(target_os = "macos") {
            "mac"
        } else if cfg!(windows) {
            "win"
        } else {
            "linux"
        };
        // To servers of 2.4 this says that both of these are known, which they then choose.
        let both = ["AES-256-GCM", "AES-128-GCM"]
            .iter()
            .all(|name| ciphers.contains(name));
        let old = if both { "IV_NCP=2\n" } else { "" };
        let about = format!(
            "IV_VER=2.6.0\nIV_PLAT={system}\nIV_PROTO={ABLE}\n{old}IV_CIPHERS={}\nIV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\nIV_SSO=webauth,openurl,crtext\nIV_GUI_VER=tunnelrow\n",
            ciphers.join(":")
        );
        (options, about)
    }

    fn flush(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let Stage::Tries(connection) = &mut self.stage else {
            return;
        };
        let remote = connection.remote;
        for channel in &mut connection.channels {
            for message in channel.out(remote.as_ref(), now) {
                let mut head = [0; HEAD];
                head[0] = message.kind << 3 | channel.key;
                head[1..].copy_from_slice(&connection.own);
                let mut data = connection
                    .wrap
                    .seal(head, &message.body, connection.seconds);
                if message.kind == RESET_CLIENT_OWN {
                    data.extend(connection.wrap.sealed().unwrap_or_default());
                }
                connection.said = now;
                actions.push(Action::Send {
                    to: connection.server,
                    data,
                });
            }
        }
    }

    fn control(
        &mut self,
        data: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> Result<(), Trouble> {
        let (options, about) = self.told();
        let secret = self.secret();
        let user = self.user.clone().unwrap_or_default();
        let signs_in = self.profile.signs_in;
        let hello = Hello {
            options: &options,
            user: if signs_in { &user } else { "" },
            password: if signs_in { &secret } else { "" },
            about: &about,
        };
        let Stage::Tries(connection) = &mut self.stage else {
            return Ok(());
        };
        let (Some(config), Some(message)) = (&self.config, connection.wrap.open(data)) else {
            return Ok(());
        };
        match connection.remote {
            None if message.kind == RESET_SERVER && message.key == 0 => {
                connection.remote = Some(message.session);
            }
            Some(remote) if remote == message.session => {}
            _ => return Ok(()),
        }
        if message.kind == SOFT_RESET
            && !connection.channels.iter().any(|one| one.key == message.key)
        {
            if connection.keys.is_empty() || message.key == 0 {
                return Ok(());
            }
            let channel =
                Channel::new(config, message.key, SOFT_RESET, now).map_err(|_| Trouble::Again)?;
            connection.renewing(channel);
        }
        if !matches!(
            message.kind,
            SOFT_RESET | CONTROL | RESET_SERVER | crate::channel::ACK
        ) {
            return Ok(());
        }
        let own = connection.own;
        let Some(channel) = connection
            .channels
            .iter_mut()
            .find(|one| one.key == message.key)
        else {
            return Ok(());
        };
        let agreed = channel.is_agreed();
        let texts = channel
            .take(message.kind, &message.body, own, &hello)
            .map_err(Trouble::Next)?;
        let newly = !agreed && channel.is_agreed();
        connection.heard = now;
        if channel.is_answered()
            && signs_in
            && !connection.signed
            && message.key == 0
            && channel.has_greeted()
        {
            connection.signed = true;
            self.tries += 1;
        }
        if newly && message.key != 0 {
            self.keys(message.key)?;
        }
        for text in texts {
            self.heard(&text, now, actions)?;
        }
        Ok(())
    }

    /// Makes the keys for packets out of an agreement.
    fn keys(&mut self, key: u8) -> Result<(), Trouble> {
        let digest = self.profile.digest;
        let ciphers = self.ciphers();
        let Stage::Tries(connection) = &mut self.stage else {
            return Ok(());
        };
        let (Some(pushed), Some(remote)) = (&connection.pushed, connection.remote) else {
            return Ok(());
        };
        let Some(channel) = connection.channels.iter().find(|one| one.key == key) else {
            return Ok(());
        };
        let cipher = match (&pushed.cipher, pushed.cipher()) {
            (Some(_), Some(cipher)) if ciphers.contains(&cipher) => cipher,
            (Some(name), _) => {
                let name = tunnelrow_core::text::shown(name);
                return Err(Trouble::Next(format!(
                    "the server wants {name}, which the file does not allow"
                )));
            }
            // Servers before 2.4 do not choose, they only say what they have.
            (None, _) => {
                let named = channel
                    .options
                    .split(',')
                    .find_map(|part| part.strip_prefix("cipher "));
                let found = named
                    .and_then(Cipher::named)
                    .filter(|cipher| ciphers.contains(cipher));
                found.or_else(|| ciphers.first().copied()).ok_or_else(|| {
                    Trouble::Next("no way of encrypting is left that both sides know".to_owned())
                })?
            }
        };
        let block = channel.block(pushed.exported, (&connection.own, &remote));
        let keys = block.and_then(|block| Keys::new(&block, cipher, digest, key, pushed.peer));
        let keys = keys.ok_or(Trouble::Again)?;
        connection.keys.insert(0, (key, keys));
        connection.keys.truncate(2);
        self.cipher = Some(cipher);
        Ok(())
    }

    /// Takes one text of the server.
    fn heard(
        &mut self,
        said: &str,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> Result<(), Trouble> {
        let (word, rest) = said.split_once(',').unwrap_or((said, ""));
        match word {
            // OpenVPN takes nothing of such a message either.
            "PUSH_REPLY"
                if rest
                    .trim_end_matches(['\r', '\n'])
                    .contains(|letter: char| letter.is_ascii_control()) =>
            {
                let reason = "the server hands out options with characters that nobody can see";
                return Err(Trouble::Next(reason.to_owned()));
            }
            "PUSH_REPLY" => self.pushed(rest.trim_end(), now, actions)?,
            "AUTH_FAILED" => return Err(Trouble::Refused(rest.to_owned())),
            "AUTH_PENDING" => {
                let wait = rest
                    .split(',')
                    .find_map(|part| part.strip_prefix("timeout "));
                let wait = wait.and_then(|wait| wait.trim().parse().ok()).unwrap_or(60);
                if let Stage::Tries(connection) = &mut self.stage {
                    connection.until =
                        now + Duration::from_secs(wait).min(Duration::from_secs(600));
                }
            }
            "INFO_PRE" | "INFO" => {
                if let Some(told) = rest.strip_prefix("CR_TEXT:") {
                    let told = told
                        .split_once(':')
                        .map_or(told, |(_, told)| told)
                        .to_owned();
                    self.ask(
                        Asked::Reply,
                        Question::Code {
                            text: told,
                            reason: None,
                        },
                        actions,
                    );
                } else {
                    let web = rest
                        .strip_prefix("WEB_AUTH:")
                        .and_then(|rest| rest.split_once(':'));
                    let address = web
                        .map(|(_, address)| address)
                        .or(rest.strip_prefix("OPEN_URL:"));
                    if let Some(address) = address {
                        let address = address.to_owned();
                        self.ask(Asked::Browser, Question::Browser { address }, actions);
                    }
                }
            }
            "RESTART" | "HALT" => {
                let told = tunnelrow_core::text::shown(rest);
                return Err(if word == "HALT" && !told.is_empty() {
                    Trouble::Over(format!("the server ended it: {told}"))
                } else {
                    Trouble::Again
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn pushed(
        &mut self,
        options: &str,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> Result<(), Trouble> {
        let Stage::Tries(connection) = &mut self.stage else {
            return Ok(());
        };
        if connection.pushed.is_some() {
            return Ok(());
        }
        let mut more = false;
        for option in options.split(',') {
            let words = words(option);
            let read = words.as_ref().map(|words| words.join(" "));
            if read.as_deref() == Some("push-continuation 2") {
                more = true;
                continue;
            }
            let word = words.as_ref().and_then(|words| words.first());
            let word = word.map_or("", String::as_str);
            let about_routes = matches!(
                word,
                "route" | "route-ipv6" | "redirect-gateway" | "dhcp-option" | "dns"
            );
            let mut filters = self.profile.filters.iter();
            // OpenVPN compares the line without the spaces before it. What the line means has to pass as well, because
            // quotes and tabs would hide it.
            let line = option.trim_start_matches(|letter: char| {
                letter.is_ascii_whitespace() || letter == '\x0b'
            });
            let filter = filters.find(|filter| {
                let fits = |text: &str| text.starts_with(filter.text.as_str());
                fits(line) || read.as_deref().is_some_and(fits)
            });
            match filter.map(|filter| filter.verdict) {
                Some(Verdict::Ignore) => {}
                Some(Verdict::Reject) => {
                    return Err(Trouble::Next(format!(
                        "the server says \"{}\", which the file refuses",
                        tunnelrow_core::text::shown(word)
                    )));
                }
                _ if about_routes && self.profile.own_routes => {}
                _ => {
                    if let Some(words) = &words {
                        connection.got.option(words);
                    }
                }
            }
        }
        if more {
            return Ok(());
        }
        let mut pushed = std::mem::take(&mut connection.got);
        for option in &self.profile.options {
            pushed.take(option);
        }
        pushed.framing = pushed.framing.or(self.profile.framing);
        pushed.finish();
        if let Some(problem) = &pushed.problem {
            return Err(Trouble::Next(problem.clone()));
        }
        if let Some(token) = pushed.token.take() {
            self.token = Some(token);
        }
        let offer = pushed.offer.clone();
        connection.pushed = Some(pushed);
        connection.said = now;
        self.keys(0)?;
        self.failures = 0;
        self.tries = 0;
        self.worked = true;
        self.asked = None;
        // A code works once.
        self.code = None;
        self.challenge = None;
        actions.push(Action::Tell(News::Offer(offer)));
        Ok(())
    }

    fn handle(&mut self, trouble: Trouble, now: Instant, actions: &mut Vec<Action>) {
        match trouble {
            Trouble::Over(reason) => self.end(reason, actions),
            Trouble::Again => self.again(None, now, actions),
            Trouble::Next(reason) => self.again(Some(reason), now, actions),
            Trouble::Refused(told) => self.refused(&told, now, actions),
        }
    }

    /// Goes on with the next server, at first at once and then slower.
    fn again(&mut self, reason: Option<String>, now: Instant, actions: &mut Vec<Action>) {
        if matches!(&self.stage, Stage::Tries(connection) if connection.signed) {
            // A code works once, and nobody knows whether this one was used.
            self.code = None;
            self.challenge = None;
        }
        self.at = self.at.wrapping_add(1);
        self.failures = self.failures.saturating_add(1);
        self.asked = None;
        let round = u32::try_from(self.servers.len()).unwrap_or(1).max(1);
        let pause = match self.failures / round {
            0 => Duration::ZERO,
            rounds => LONGEST_PAUSE.min(Duration::from_secs(1 << rounds.min(6))),
        };
        self.stage = Stage::Pauses(now + pause);
        actions.push(Action::Tell(if self.worked || reason.is_some() {
            News::Lost { reason }
        } else {
            News::Connecting
        }));
    }

    fn refused(&mut self, told: &str, now: Instant, actions: &mut Vec<Action>) {
        self.tries = 0;
        if let Some(rest) = told.strip_prefix("TEMP") {
            let (flags, told) = later(rest);
            let reason = format!("the server says to try again later{}", because(told));
            self.again(Some(reason), now, actions);
            if let Stage::Pauses(until) = &mut self.stage {
                *until = (*until).max(now + flags);
            }
            return;
        }
        if told.starts_with("Data channel cipher negotiation failed") {
            let reason = format!(
                "the server and the file have no way of encrypting in common{}",
                because(told)
            );
            return self.again(Some(reason), now, actions);
        }
        let had_code = self.code.take().is_some() && self.worked;
        self.challenge = None;
        let had_token = self.token.take().is_some();
        // CRV1:flags:number:user:text is a question and no refusal.
        let parts: Vec<&str> = told.splitn(5, ':').collect();
        if let ["CRV1", _, number, _, question] = parts[..] {
            self.challenge = Some(number.to_owned());
            self.stage = Stage::Asks;
            let text = question.to_owned();
            return self.ask(Asked::Code, Question::Code { text, reason: None }, actions);
        }
        if had_token || had_code {
            // The session ran out, or the code was wrong. The password was right before.
            self.stage = Stage::Pauses(now);
            return;
        }
        if !self.profile.signs_in {
            let reason = because(told);
            return self.end(
                format!("the server does not let this client in{reason}"),
                actions,
            );
        }
        self.password = None;
        self.why = Some(format!(
            "the server did not take the password{}",
            because(told)
        ));
        actions.push(Action::Tell(News::Refused(Purpose::Password)));
        self.stage = Stage::Pauses(now);
    }

    fn act(&mut self, now: Instant, actions: &mut Vec<Action>) -> Result<(), Trouble> {
        let (Some(config), Stage::Tries(connection)) = (&self.config, &mut self.stage) else {
            return Ok(());
        };
        if let Some(pushed) = &connection.pushed {
            let ping = pushed
                .ping
                .unwrap_or(USUAL_PING)
                .max(Duration::from_secs(1));
            let restart = pushed.restart.unwrap_or(USUAL_RESTART).max(ping * 2);
            if now.duration_since(connection.heard) > restart {
                return Err(Trouble::Again);
            }
            if now.duration_since(connection.said) >= ping {
                connection.send(&PING, now, actions);
            }
            let newest = connection.channels.last();
            let used = connection
                .keys
                .first()
                .is_some_and(|(_, keys)| keys.is_used_up());
            if let Some(newest) = newest {
                let age = now.duration_since(newest.began);
                if newest.is_agreed() && (age > RENEW || used) {
                    let key = newest.key % 7 + 1;
                    let channel =
                        Channel::new(config, key, SOFT_RESET, now).map_err(|_| Trouble::Again)?;
                    connection.renewing(channel);
                } else if !newest.is_agreed() && age > PATIENCE * 3 {
                    return Err(Trouble::Again);
                }
            }
            return Ok(());
        }
        if now > connection.until {
            return Err(Trouble::Next(silence(
                connection,
                self.profile.hidden.is_some(),
            )));
        }
        let agreed = connection
            .channels
            .first_mut()
            .filter(|channel| channel.is_agreed());
        if let Some(channel) = agreed
            && connection
                .asked
                .is_none_or(|asked| now.duration_since(asked) > ASK_AGAIN)
        {
            connection.asked = Some(now);
            channel.say("PUSH_REQUEST").map_err(|_| Trouble::Again)?;
        }
        Ok(())
    }
}

impl Connection {
    /// Adds an agreement on new keys. The one before it stays until this one is ready.
    fn renewing(&mut self, channel: Channel) {
        if self.channels.len() > 1 {
            self.channels.remove(0);
        }
        self.channels.push(channel);
    }

    fn send(&mut self, packet: &[u8], now: Instant, actions: &mut Vec<Action>) {
        let framing = self.pushed.as_ref().and_then(|pushed| pushed.framing);
        let Some((_, keys)) = self.keys.first_mut() else {
            return;
        };
        if let Some(data) = keys.seal(&frame(framing, packet)) {
            self.said = now;
            actions.push(Action::Send {
                to: self.server,
                data,
            });
        }
    }
}

impl Adapter for Session {
    fn outbound(
        &mut self,
        packet: &[u8],
        _: IpAddr,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        if let Stage::Tries(connection) = &mut self.stage {
            connection.send(packet, now, actions);
        }
        true
    }

    fn inbound(&mut self, data: &[u8], from: SocketAddr, now: Instant, actions: &mut Vec<Action>) {
        let (Some(first), Stage::Tries(connection)) = (data.first(), &mut self.stage) else {
            return;
        };
        if from != connection.server {
            return;
        }
        if matches!(first >> 3, 6 | 9) {
            let framing = connection.pushed.as_ref().and_then(|pushed| pushed.framing);
            let keys = connection
                .keys
                .iter_mut()
                .find(|(key, _)| *key == first & 7);
            let Some(packet) = keys.and_then(|(_, keys)| keys.open(data)) else {
                return;
            };
            connection.heard = now;
            if let Some(packet) = unframe(framing, packet).filter(|packet| packet[..] != PING) {
                actions.push(Action::Receive(packet));
            }
            return;
        }
        if let Err(trouble) = self.control(data, now, actions) {
            self.handle(trouble, now, actions);
        }
        if let Err(trouble) = self.act(now, actions) {
            self.handle(trouble, now, actions);
        }
        self.flush(now, actions);
    }

    fn tick(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if let Stage::Pauses(until) = self.stage
            && now >= until
        {
            self.begin(now, actions);
        }
        if let Err(trouble) = self.act(now, actions) {
            self.handle(trouble, now, actions);
        }
        self.flush(now, actions);
    }

    fn renew(&mut self) {
        // The server may have forgotten this client, or sees it at another address.
        if matches!(self.stage, Stage::Tries(_) | Stage::Pauses(_)) {
            self.stage = Stage::Pauses(Instant::now());
            self.failures = 0;
        }
    }

    fn overhead(&self) -> u16 {
        let old = |cipher: Cipher| cipher.name().ends_with("CBC");
        let is_old = self
            .cipher
            .map_or_else(|| self.ciphers().into_iter().any(old), old);
        // A signature instead of a tag, a number of its own, and padding.
        if is_old {
            data::OVERHEAD + 64
        } else {
            data::OVERHEAD
        }
    }

    fn step(&self) -> u16 {
        1
    }

    fn health(&self, now: Instant) -> Health {
        let mut agreed = None;
        let state = match &self.stage {
            Stage::Over => State::Ended,
            _ if self.asked.is_some() => State::Asks,
            Stage::Asks => State::Asks,
            Stage::Tries(connection) if connection.pushed.is_some() => {
                let ready = connection
                    .channels
                    .iter()
                    .rev()
                    .find(|channel| channel.is_agreed());
                agreed = ready.map(|channel| now.duration_since(channel.began));
                let ping = connection.pushed.as_ref().and_then(|pushed| pushed.ping);
                // Three of them can hardly get lost in a row.
                if now.duration_since(connection.heard) > ping.unwrap_or(USUAL_PING) * 3 {
                    State::Lost
                } else {
                    State::Up
                }
            }
            _ if self.worked => State::Lost,
            _ => State::Connecting,
        };
        Health { state, agreed }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        self.servers.iter().map(|(server, _)| *server).collect()
    }

    fn answer(&mut self, answer: Answer, now: Instant, actions: &mut Vec<Action>) {
        let Some(asked) = self.asked.take() else {
            return;
        };
        self.why = None;
        match (asked, answer) {
            (Asked::Text(Purpose::User), Answer::Text { text, .. }) => {
                self.user = Some(text.text().to_owned());
            }
            (Asked::Text(Purpose::Passphrase), Answer::Text { text, .. }) => {
                self.passphrase = Some(text);
            }
            (Asked::Text(_), Answer::Text { text, .. }) => self.password = Some(text),
            (Asked::Code, Answer::Text { text, .. }) => self.code = Some(text),
            (Asked::Reply, Answer::Text { text, .. }) => {
                let reply = Zeroizing::new(format!("CR_RESPONSE,{}", STANDARD.encode(text.text())));
                if let Stage::Tries(connection) = &mut self.stage
                    && let Some(channel) = connection.channels.first_mut()
                    && channel.say(&reply).is_err()
                {
                    self.handle(Trouble::Again, now, actions);
                }
            }
            (Asked::Browser, Answer::Opened {}) => {}
            _ => return self.end("signing in was cancelled".to_owned(), actions),
        }
        if matches!(self.stage, Stage::Asks) {
            self.begin(now, actions);
        }
        self.flush(now, actions);
    }

    fn broken(&mut self, now: Instant, actions: &mut Vec<Action>) {
        // One over UDP does not break. What is said here is about an earlier one then.
        if self.is_over_tcp() {
            let is_new =
                matches!(&self.stage, Stage::Tries(connection) if connection.remote.is_none());
            let reason = is_new.then(|| "no connection to the server over TCP. Is its address and port right, and is TCP let through?".to_owned());
            self.again(reason, now, actions);
        }
    }

    fn close(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if let Stage::Tries(connection) = &mut self.stage {
            connection.send(&BYE, now, actions);
        }
        self.stage = Stage::Over;
    }
}

#[cfg(feature = "lab")]
impl Session {
    /// As after so many packets that new keys are needed.
    pub fn wear_out(&mut self) {
        if let Stage::Tries(connection) = &mut self.stage {
            for (_, keys) in &mut connection.keys {
                keys.wear_out(0xf000_0000);
            }
        }
    }

    /// How many agreements on keys there are now.
    pub fn agreements(&self) -> usize {
        match &self.stage {
            Stage::Tries(connection) => connection.channels.len(),
            _ => 0,
        }
    }
}

/// Used where a file is read, so that a bad key is known at once.
pub(crate) fn fits(
    profile: &OpenVpn,
    key: Option<&str>,
    tunnel_key: Option<&str>,
) -> Result<(), String> {
    let mut open = profile.clone();
    if key.is_some_and(trust::is_locked) {
        // The passphrase is asked for when it is needed.
        open.certificate = None;
    }
    trust::config(&open, key.map(|key| (key, None))).map_err(|error| error.to_string())?;
    let hidden = profile.hidden.zip(tunnel_key);
    if Wrap::new(hidden, profile.digest).is_none() {
        return Err("the key that hides the connection cannot be read".to_owned());
    }
    Ok(())
}
