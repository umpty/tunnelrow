//! One agreement on keys: messages that arrive in order over a network that loses them, TLS inside those, and in that
//! what both sides chose.

use crate::keys::{self, Block, Chosen, KEYS};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) const SOFT_RESET: u8 = 3;
pub(crate) const CONTROL: u8 = 4;
pub(crate) const ACK: u8 = 5;
pub(crate) const RESET_CLIENT: u8 = 7;
pub(crate) const RESET_SERVER: u8 = 8;
pub(crate) const RESET_CLIENT_OWN: u8 = 10;

/// Small enough for a network in a network in a network.
const PIECE: usize = 1024;
const FLYING: usize = 6;
const EARLY: u32 = 16;
const MOST_ACKS: usize = 8;
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(8);
/// More than the largest chain of certificates needs.
const MOST_WAITING: usize = 1 << 17;
const MOST_TEXT: usize = 1 << 17;
const RECORD_HEAD: usize = 5;
const LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";

struct Sent {
    number: u32,
    kind: u8,
    body: Vec<u8>,
    again: Instant,
    wait: Duration,
}

/// A message on its way out, still without what is wrapped around it.
pub(crate) struct Outgoing {
    pub(crate) kind: u8,
    pub(crate) body: Vec<u8>,
}

/// What is said in the first message inside TLS.
pub(crate) struct Hello<'a> {
    pub(crate) options: &'a str,
    pub(crate) user: &'a str,
    pub(crate) password: &'a str,
    pub(crate) about: &'a str,
}

pub(crate) struct Channel {
    pub(crate) key: u8,
    pub(crate) began: Instant,
    tls: ClientConnection,
    chosen: Chosen,
    greeted: bool,
    /// What the server chose, and the options that it says it has.
    server: Option<([u8; 32], [u8; 32])>,
    pub(crate) options: String,
    next: u32,
    flying: VecDeque<Sent>,
    waiting: Vec<u8>,
    expected: u32,
    early: BTreeMap<u32, Vec<u8>>,
    acks: VecDeque<u32>,
    records: Vec<u8>,
    text: Vec<u8>,
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes)
}

fn string(text: &str) -> Zeroizing<Vec<u8>> {
    let length = u16::try_from(text.len() + 1).unwrap_or(0);
    // As much room as it needs, so that no copy of it stays behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() + 3));
    bytes.extend(length.to_be_bytes());
    if length > 0 {
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
    }
    bytes
}

/// Splits a text with its length in front from what follows.
fn cut(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

impl Channel {
    pub(crate) fn new(
        config: &Arc<rustls::ClientConfig>,
        key: u8,
        opening: u8,
        now: Instant,
    ) -> Result<Self, String> {
        // The name is not sent and not looked at. Who the server is follows from its certificate alone.
        let nobody = ServerName::from(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let tls =
            ClientConnection::new(Arc::clone(config), nobody).map_err(|error| error.to_string())?;
        let no_chance = || "the system gives no random numbers".to_owned();
        let mut channel = Self {
            key,
            began: now,
            tls,
            chosen: Chosen {
                secret: Zeroizing::new(random().ok_or_else(no_chance)?),
                first: random().ok_or_else(no_chance)?,
                second: random().ok_or_else(no_chance)?,
            },
            greeted: false,
            server: None,
            options: String::new(),
            next: 0,
            flying: VecDeque::new(),
            waiting: Vec::new(),
            expected: 0,
            early: BTreeMap::new(),
            acks: VecDeque::new(),
            records: Vec::new(),
            text: Vec::new(),
        };
        channel.fly(opening, Vec::new(), now);
        Ok(channel)
    }

    fn fly(&mut self, kind: u8, body: Vec<u8>, now: Instant) {
        self.flying.push_back(Sent {
            number: self.next,
            kind,
            body,
            again: now,
            wait: FIRST_WAIT,
        });
        self.next += 1;
    }

    /// True once the server has answered the first message.
    pub(crate) fn is_answered(&self) -> bool {
        self.expected > 0
    }

    pub(crate) fn has_greeted(&self) -> bool {
        self.greeted
    }

    pub(crate) fn is_agreed(&self) -> bool {
        self.server.is_some()
    }

    /// Takes a message of the server. Gives the texts that were inside it.
    pub(crate) fn take(
        &mut self,
        kind: u8,
        body: &[u8],
        session: [u8; 8],
        hello: &Hello<'_>,
    ) -> Result<Vec<String>, String> {
        let Some(number) = self.acknowledged(kind, body, session) else {
            return Ok(Vec::new());
        };
        let Some((number, payload)) = number else {
            return Ok(Vec::new());
        };
        if number >= self.expected.saturating_add(EARLY) {
            return Ok(Vec::new());
        }
        // Also when it was here before: the answer to it may be lost.
        if !self.acks.contains(&number) {
            self.acks.push_back(number);
        }
        if number >= self.expected {
            let payload = if kind == CONTROL {
                payload.to_vec()
            } else {
                Vec::new()
            };
            self.early.entry(number).or_insert(payload);
        }
        while let Some(payload) = self.early.remove(&self.expected) {
            self.expected += 1;
            self.records.extend(payload);
        }
        if self.records.len() > MOST_WAITING {
            return Err("the server says too much".to_owned());
        }
        self.read(hello)
    }

    /// Takes the numbers of our messages that arrived. Inside is the number and the content of this one, if it has any.
    #[expect(
        clippy::option_option,
        reason = "nothing to do with it, and nothing in it, are two things"
    )]
    fn acknowledged<'a>(
        &mut self,
        kind: u8,
        body: &'a [u8],
        session: [u8; 8],
    ) -> Option<Option<(u32, &'a [u8])>> {
        let (count, mut rest) = body.split_first()?;
        let mut arrived = Vec::new();
        for _ in 0..*count {
            let (number, left) = rest.split_first_chunk::<4>()?;
            arrived.push(u32::from_be_bytes(*number));
            rest = left;
        }
        if *count > 0 {
            let (own, left) = rest.split_first_chunk::<8>()?;
            if *own != session {
                return None;
            }
            rest = left;
        }
        self.flying.retain(|sent| !arrived.contains(&sent.number));
        if kind == ACK {
            return Some(None);
        }
        let (number, payload) = rest.split_first_chunk::<4>()?;
        Some(Some((u32::from_be_bytes(*number), payload)))
    }

    fn read(&mut self, hello: &Hello<'_>) -> Result<Vec<String>, String> {
        let mut texts = Vec::new();
        // One record at a time, because the end of the first message is only known by that.
        while let Some(length) = self.records.get(3..RECORD_HEAD) {
            let length = RECORD_HEAD + usize::from(u16::from_be_bytes([length[0], length[1]]));
            if self.records.len() < length {
                break;
            }
            let record: Vec<u8> = self.records.drain(..length).collect();
            let mut left = record.as_slice();
            while !left.is_empty() {
                let read = self
                    .tls
                    .read_tls(&mut left)
                    .map_err(|error| error.to_string())?;
                if read == 0 {
                    break;
                }
                self.tls
                    .process_new_packets()
                    .map_err(|error| match error {
                        rustls::Error::General(text) => text,
                        other => format!("no agreement with the server: {other}"),
                    })?;
            }
            let mut plain = Vec::new();
            // Nothing more to read is an error here, and what came before it is in `plain`.
            let _ = self.tls.reader().read_to_end(&mut plain);
            if plain.is_empty() {
                continue;
            }
            if self.server.is_none() {
                plain = self
                    .met(&plain)
                    .ok_or("the server answers in a form that is not known")?;
            }
            self.text.extend(plain);
            if self.text.len() > MOST_TEXT {
                return Err("the server says too much".to_owned());
            }
            while let Some(end) = self.text.iter().position(|byte| *byte == 0) {
                let text: Vec<u8> = self.text.drain(..=end).take(end).collect();
                texts.push(String::from_utf8_lossy(&text).into_owned());
            }
        }
        if !self.tls.is_handshaking() && !self.greeted {
            self.greeted = true;
            let greeting = Zeroizing::new(
                [
                    &[0, 0, 0, 0, 2][..],
                    self.chosen.secret.as_ref(),
                    &self.chosen.first,
                    &self.chosen.second,
                    &string(hello.options),
                    &string(hello.user),
                    &string(hello.password),
                    &string(hello.about),
                ]
                .concat(),
            );
            self.tls
                .writer()
                .write_all(&greeting)
                .map_err(|error| error.to_string())?;
        }
        Ok(texts)
    }

    /// Reads what the server chose. Gives what follows it, which is for the texts.
    fn met(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        let rest = plain.strip_prefix(&[0, 0, 0, 0])?;
        let (version, rest) = rest.split_first()?;
        let (first, rest) = rest.split_first_chunk::<32>()?;
        let (second, rest) = rest.split_first_chunk::<32>()?;
        let (options, mut rest) = cut(rest)?;
        if version & 15 != 2 {
            return None;
        }
        self.server = Some((*first, *second));
        String::from_utf8_lossy(options)
            .trim_end_matches('\0')
            .clone_into(&mut self.options);
        // An empty name, password and description may follow. A text would be longer than what is left.
        for _ in 0..3 {
            match cut(rest) {
                Some((_, left)) => rest = left,
                None => break,
            }
        }
        Some(rest.to_vec())
    }

    pub(crate) fn say(&mut self, text: &str) -> Result<(), String> {
        let bytes = Zeroizing::new([text.as_bytes(), &[0]].concat());
        self.tls
            .writer()
            .write_all(&bytes)
            .map_err(|error| error.to_string())
    }

    /// The keys for packets, from TLS itself or from what both sides chose.
    pub(crate) fn block(&self, exported: bool, sessions: (&[u8; 8], &[u8; 8])) -> Option<Block> {
        let (first, second) = self.server.as_ref()?;
        if !exported {
            return Some(keys::agree(&self.chosen, (first, second), sessions));
        }
        let mut block = Zeroizing::new([0; KEYS]);
        self.tls
            .export_keying_material(block.as_mut_slice(), LABEL, None)
            .ok()?;
        Some(block)
    }

    /// Everything that has to go out now: new messages, those that got lost, and answers to those of the server.
    pub(crate) fn out(&mut self, remote: Option<&[u8; 8]>, now: Instant) -> Vec<Outgoing> {
        while self.tls.wants_write() {
            if self.tls.write_tls(&mut self.waiting).is_err() {
                break;
            }
        }
        // The server has to answer the first message before there is anything to say.
        while self.is_answered() && !self.waiting.is_empty() && self.flying.len() < FLYING {
            let length = self.waiting.len().min(PIECE);
            let piece = self.waiting.drain(..length).collect();
            self.fly(CONTROL, piece, now);
        }
        let mut out = Vec::new();
        for at in 0..self.flying.len() {
            if self.flying[at].again > now {
                continue;
            }
            let mut body = self.answers(remote);
            let sent = &mut self.flying[at];
            sent.again = now + sent.wait;
            sent.wait = (sent.wait * 2).min(LONGEST_WAIT);
            body.extend(sent.number.to_be_bytes());
            body.extend(&sent.body);
            out.push(Outgoing {
                kind: sent.kind,
                body,
            });
        }
        while !self.acks.is_empty() && remote.is_some() {
            out.push(Outgoing {
                kind: ACK,
                body: self.answers(remote),
            });
        }
        out
    }

    fn answers(&mut self, remote: Option<&[u8; 8]>) -> Vec<u8> {
        let Some(remote) = remote.filter(|_| !self.acks.is_empty()) else {
            return vec![0];
        };
        let count = self.acks.len().min(MOST_ACKS);
        let mut body = vec![u8::try_from(count).unwrap_or(0)];
        for number in self.acks.drain(..count) {
            body.extend(number.to_be_bytes());
        }
        body.extend(remote);
        body
    }
}
