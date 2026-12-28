//! IKE version 1 with a shared secret, RFC 2409: main mode, quick mode, NAT traversal of RFC 3947 and its drafts, and
//! asking whether the other side is alive, RFC 3706.

use crate::esp::{Pair, Suite};
use crate::suite::{Cipher, Group, Half, Hash, Key, Secret, random, same};
use crate::wire::{self, Attribute, Header, Notice, Payload, Proposal, Transform};
use crate::{Fault, Output, SHARED, START, State};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const VERSION: u8 = 0x10;
const MAIN: u8 = 2;
const INFORMATION: u8 = 5;
const QUICK: u8 = 32;
const ENCRYPTED: u8 = 1;

const SA: u8 = 1;
const KEY: u8 = 4;
const IDENTITY: u8 = 5;
const HASH: u8 = 8;
const NONCE: u8 = 10;
const NOTICE: u8 = 11;
const DELETE: u8 = 12;
const VENDOR: u8 = 13;

const ISAKMP: u8 = 1;
const ESP: u8 = 3;
const DOMAIN: [u8; 4] = [0, 0, 0, 1];
const SECONDS: u32 = 1;
const NO_PROPOSAL: u16 = 14;
const LAST_ERROR: u16 = 8192;
const LIFETIME: u16 = 24576;
const FIRST_CONTACT: u16 = 24578;
const ARE_YOU_THERE: u16 = 36136;
const I_AM: u16 = 36137;

const RFC: [u8; 16] = [
    0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f,
];
const DRAFT3: [u8; 16] = [
    0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f, 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56,
];
const DRAFT2: [u8; 16] = [
    0xcd, 0x60, 0x46, 0x43, 0x35, 0xdf, 0x21, 0xf8, 0x7c, 0xfd, 0xb2, 0xfc, 0x68, 0xb6, 0xa4, 0x48,
];
const DRAFT2_LINE: [u8; 16] = [
    0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e, 0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f,
];
/// The last two bytes are a version.
const ALIVE: [u8; 16] = [
    0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00,
];

const FIRST_WAIT: Duration = Duration::from_secs(1);
const TRIES: u32 = 4;
/// The first message is repeated more often, and at an even pace: some servers do not listen for a while after a
/// goodbye, and nobody wants to wait longer than that.
const STEADY: Duration = Duration::from_secs(2);
const STEADY_TRIES: u32 = 15;
/// After so many questions without an answer old ciphers are offered too, when they are allowed.
const STRONG_TRIES: u32 = 3;
const IKE_LIFE: Duration = Duration::from_hours(8);
const ESP_LIFE: Duration = Duration::from_hours(1);
const LEAST_LIFE: Duration = Duration::from_secs(10);
/// How long old keys still open what was on its way.
const OVERLAP: Duration = Duration::from_secs(30);
const AGAIN: Duration = Duration::from_secs(20);
/// Keeps the door of a NAT open, and finds a dead server.
const KEEP: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(3);
const QUESTIONS: u32 = 5;
const MOST_ANSWERED: usize = 8;
const MOST_PAIRS: usize = 8;
/// Numbers of messages that are remembered. After half of them there is a new agreement, and after all of them nothing
/// new is taken under the old one.
const MOST_NUMBERS: usize = 1 << 14;
const NONCE_SIZES: std::ops::RangeInclusive<usize> = 8..=256;

/// What the keys are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protect {
    /// Packets between the two machines themselves, of one protocol and one port on each side.
    Transport {
        protocol: u8,
        ours: u16,
        theirs: u16,
    },
}

#[derive(Clone)]
pub struct Config {
    pub server: IpAddr,
    /// The address that this machine has towards the server, behind a NAT the one from before it.
    pub local: IpAddr,
    pub secret: Secret,
    /// How this side calls itself. Without a name it is the address.
    pub name: Option<String>,
    pub protect: Protect,
    /// Also offers 3DES and groups of 1024 and 1536 bits, once the server took nothing better.
    pub weak: bool,
}

impl Config {
    fn identity(&self) -> Vec<u8> {
        self.name.as_ref().map_or_else(
            || address_identity(self.local, 0, 0),
            |name| {
                let kind = if name.contains('@') { 3 } else { 2 };
                [&[kind, 0, 0, 0], name.as_bytes()].concat()
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Offer {
    cipher: Cipher,
    hash: Hash,
    group: Group,
}

impl Offer {
    fn weak(self) -> bool {
        self.cipher.weak() || self.group.weak()
    }
}

const STRONG: [(Cipher, Hash); 4] = [
    (Cipher::Aes256, Hash::Sha256),
    (Cipher::Aes128, Hash::Sha256),
    (Cipher::Aes256, Hash::Sha1),
    (Cipher::Aes128, Hash::Sha1),
];

fn with(group: Group) -> impl Iterator<Item = Offer> {
    STRONG.into_iter().map(move |(cipher, hash)| Offer {
        cipher,
        hash,
        group,
    })
}

/// In the order of preference.
fn offers(weak: bool) -> Vec<Offer> {
    let mut all: Vec<Offer> = [Group::Modp2048, Group::Modp4096, Group::Modp3072]
        .into_iter()
        .flat_map(with)
        .collect();
    if weak {
        let old = |group| Offer {
            cipher: Cipher::TripleDes,
            hash: Hash::Sha1,
            group,
        };
        all.push(old(Group::Modp2048));
        for group in [Group::Modp1536, Group::Modp1024] {
            all.extend(with(group));
            all.push(old(group));
        }
    }
    all
}

fn suites(weak: bool) -> Vec<Suite> {
    let old = weak.then_some((Cipher::TripleDes, Hash::Sha1));
    STRONG
        .into_iter()
        .chain(old)
        .map(|(cipher, check)| Suite { cipher, check })
        .collect()
}

fn cipher_number(cipher: Cipher) -> u32 {
    if cipher == Cipher::TripleDes { 5 } else { 7 }
}

fn hash_number(hash: Hash) -> u32 {
    match hash {
        Hash::Sha1 => 2,
        Hash::Sha256 => 4,
        Hash::Sha384 => 5,
        Hash::Sha512 => 6,
    }
}

fn group_number(group: Group) -> u32 {
    match group {
        Group::Modp1024 => 2,
        Group::Modp1536 => 5,
        Group::Modp2048 => 14,
        Group::Modp3072 => 15,
        Group::Modp4096 => 16,
    }
}

/// The length of a key in bits, for ciphers that know more than one.
fn length(cipher: Cipher, kind: u16) -> Option<Attribute> {
    let bits = u32::try_from(cipher.key() * 8).unwrap_or(0);
    (cipher != Cipher::TripleDes).then_some((kind, bits))
}

fn seconds(life: Duration) -> u32 {
    u32::try_from(life.as_secs()).unwrap_or(u32::MAX)
}

fn offer_attributes(offer: Offer) -> Vec<Attribute> {
    let mut all = vec![(1, cipher_number(offer.cipher))];
    all.extend(length(offer.cipher, 14));
    all.extend([
        (2, hash_number(offer.hash)),
        (4, group_number(offer.group)),
        (3, 1),
        (11, SECONDS),
        (12, seconds(IKE_LIFE)),
    ]);
    all
}

fn suite_transform(at: usize, suite: Suite, wrap: u32) -> Transform {
    let old = suite.cipher == Cipher::TripleDes;
    let check = match suite.check {
        Hash::Sha1 => 2,
        Hash::Sha256 => 5,
        Hash::Sha384 => 6,
        Hash::Sha512 => 7,
    };
    let mut attributes = Vec::from_iter(length(suite.cipher, 6));
    attributes.extend([(4, wrap), (5, check), (1, SECONDS), (2, seconds(ESP_LIFE))]);
    Transform {
        number: u8::try_from(at + 1).unwrap_or(u8::MAX),
        id: if old { 3 } else { 12 },
        attributes,
    }
}

/// How long something agreed on lives, when the other side wants it shorter.
fn life(attributes: &[Attribute], kinds: (u16, u16), ours: Duration) -> Duration {
    let mut of_time = false;
    let mut found = ours;
    for (kind, value) in attributes {
        if *kind == kinds.0 {
            of_time = *value == SECONDS;
        } else if *kind == kinds.1 && of_time {
            found = found.min(Duration::from_secs(u64::from(*value)));
        }
    }
    found.max(LEAST_LIFE)
}

/// Every message of one exchange continues the blocks of the one before it.
#[derive(Clone)]
struct Blocks {
    key: Key,
    block: usize,
    last: Vec<u8>,
}

impl Blocks {
    fn encrypt(&mut self, mut header: Header, mut body: Vec<u8>) -> Vec<u8> {
        header.flags |= ENCRYPTED;
        body.resize(body.len().next_multiple_of(self.block), 0);
        let whole = self.key.encrypt(&self.last, &mut body);
        debug_assert!(whole, "the body was filled up");
        self.last = body[body.len() - self.block..].to_vec();
        header.message(&body)
    }

    /// Goes on with the blocks only when the caller keeps what it gets: a forged message changes nothing.
    fn decrypt(&self, body: &[u8]) -> Option<(Vec<u8>, Self)> {
        if body.is_empty() {
            return None;
        }
        let mut plain = body.to_vec();
        if !self.key.decrypt(&self.last, &mut plain) {
            return None;
        }
        let mut next = self.clone();
        next.last = body[body.len() - self.block..].to_vec();
        Some((plain, next))
    }
}

/// A message that is sent until its answer comes.
struct Pending {
    to: SocketAddr,
    data: Vec<u8>,
    due: Instant,
    wait: Duration,
    tries: u32,
    steady: bool,
}

impl Pending {
    fn new(to: SocketAddr, data: Vec<u8>, now: Instant, out: &mut Vec<Output>) -> Self {
        out.push(Output::Send {
            to,
            data: data.clone(),
        });
        Self {
            to,
            data,
            due: now + FIRST_WAIT,
            wait: FIRST_WAIT,
            tries: 1,
            steady: false,
        }
    }

    /// Sends it again when it is time. False when it was sent often enough.
    fn tick(&mut self, now: Instant, out: &mut Vec<Output>) -> bool {
        if now < self.due {
            return true;
        }
        if self.tries == if self.steady { STEADY_TRIES } else { TRIES } {
            return false;
        }
        self.tries += 1;
        self.wait = if self.steady { STEADY } else { self.wait * 2 };
        self.due = now + self.wait;
        out.push(Output::Send {
            to: self.to,
            data: self.data.clone(),
        });
        true
    }
}

/// How the other side speaks about NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nat {
    Rfc,
    Draft,
}

impl Nat {
    fn found(self) -> u8 {
        if self == Self::Rfc { 20 } else { 130 }
    }

    fn original(self) -> u8 {
        if self == Self::Rfc { 21 } else { 131 }
    }

    fn transport(self) -> u32 {
        if self == Self::Rfc { 4 } else { 61_444 }
    }
}

enum Step {
    /// Waits for the choice of the server.
    Choice,
    /// Waits for its half of the key.
    Half(Offer, Box<Half>),
    /// Waits for its proof that it knows the secret.
    Proof(Offer, Box<Fresh>),
}

/// The keys of an agreement whose other side has not proven itself.
struct Fresh {
    derive: Secret,
    prove: Secret,
    blocks: Blocks,
    root: Secret,
    halves: [Vec<u8>; 2],
}

struct First {
    header: Header,
    step: Step,
    offer: Vec<u8>,
    nonce: Zeroizing<[u8; 32]>,
    nat: Option<Nat>,
    alive: bool,
    life: Duration,
    pending: Pending,
    /// What somebody said who did not prove to be the server.
    hint: Option<Fault>,
    /// Two different halves of the key came. One of them is forged, so silence after that says nothing about the secret.
    meddled: bool,
    /// There is an agreement already, that this one follows.
    again: bool,
    old: Old,
}

/// Whether old ciphers are in the offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Old {
    No,
    /// They are, and the server said nothing about the better ones. It may have slept.
    Perhaps,
    /// It took one after that, so it has to be asked for better ones again.
    Doubtful,
    /// They are, and the server has nothing better.
    Needed,
}

/// An agreement that new keys for ESP can be made under.
struct Agreement {
    header: Header,
    offer: Offer,
    derive: Secret,
    prove: Secret,
    blocks: Blocks,
    nat: Nat,
    alive: bool,
    made: Instant,
    life: Duration,
    /// Every number that was used under this agreement, by either side. Both use the same keys, so a message of ours
    /// that comes back would look right.
    numbers: BTreeSet<u32>,
    /// How the server called itself in its proof.
    server: String,
}

struct Quick {
    message: u32,
    blocks: Blocks,
    nonce: Zeroizing<[u8; 32]>,
    spi: u32,
    pending: Pending,
    old: Old,
}

/// A question for new keys that came from the server.
struct Asked {
    message: u32,
    blocks: Blocks,
    nonces: Secret,
    pair: Option<Pair>,
    question: Vec<u8>,
    answer: Vec<u8>,
}

pub struct Session {
    config: Config,
    first: Option<First>,
    agreement: Option<Agreement>,
    quick: Option<Quick>,
    asked: Vec<Asked>,
    /// The last word of an exchange of ours, for when it got lost.
    said: Option<(u32, Vec<u8>)>,
    pairs: Vec<Pair>,
    fault: Option<Fault>,
    heard: Instant,
    sent: Instant,
    questioned: Option<Instant>,
    questions: u32,
    number: u32,
    retry: Option<Instant>,
    /// The server is awake, so silence about the better ciphers means that it has none.
    awake: bool,
    /// The same for new keys for ESP.
    awake_for_esp: bool,
}

fn find<'a>(payloads: &[Payload<'a>], kind: u8) -> Option<&'a [u8]> {
    let found = payloads.iter().find(|payload| payload.kind == kind);
    found.map(|payload| payload.body)
}

fn nonce<'a>(payloads: &[Payload<'a>]) -> Option<&'a [u8]> {
    find(payloads, NONCE).filter(|nonce| NONCE_SIZES.contains(&nonce.len()))
}

/// An identity in words. The proof covers it, but everybody who knows the secret can choose it.
fn words(identity: &[u8]) -> String {
    let [kind, _, _, _, rest @ ..] = identity else {
        return "nothing".to_owned();
    };
    match (*kind, rest.len()) {
        (1, 4) => IpAddr::from([rest[0], rest[1], rest[2], rest[3]]).to_string(),
        (5, 16) => {
            let octets: [u8; 16] = rest.try_into().unwrap_or_default();
            IpAddr::from(octets).to_string()
        }
        (2 | 3, 1..=255) => String::from_utf8_lossy(rest).into_owned(),
        (kind, _) => format!("something of kind {kind}"),
    }
}

/// Whether the two identities of a quick mode are about the protocol and the ports that we asked for: first those of
/// `first`, then of `second`. A server behind a NAT can name other addresses, and the addresses are not used.
fn about(payloads: &[Payload<'_>], protocol: u8, first: u16, second: u16) -> bool {
    let mut named = payloads.iter().filter(|payload| payload.kind == IDENTITY);
    let fits = |payload: Option<&Payload<'_>>, port: u16| {
        let [high, low] = port.to_be_bytes();
        payload.is_some_and(|payload| payload.body.get(1..4) == Some(&[protocol, high, low]))
    };
    fits(named.next(), first) && fits(named.next(), second) && named.next().is_none()
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

fn address_identity(address: IpAddr, protocol: u8, port: u16) -> Vec<u8> {
    let kind = if address.is_ipv6() { 5 } else { 1 };
    let [high, low] = port.to_be_bytes();
    [&[kind, protocol, high, low][..], &octets(address)].concat()
}

fn original(address: IpAddr) -> Vec<u8> {
    let kind = if address.is_ipv6() { 5 } else { 1 };
    [&[kind, 0, 0, 0][..], &octets(address)].concat()
}

fn stretch(hash: Hash, key: &[u8], seed: &[&[u8]], size: usize) -> Secret {
    let mut out: Secret = Zeroizing::new(Vec::with_capacity(size + hash.size()));
    let mut last: Secret = Zeroizing::default();
    while out.len() < size {
        let parts: Vec<&[u8]> = std::iter::once(last.as_slice())
            .chain(seed.iter().copied())
            .collect();
        let next = hash.keyed(key, &parts);
        out.extend_from_slice(&next);
        last = next;
    }
    out.truncate(size);
    out
}

impl Fresh {
    fn new(
        config: &Config,
        offer: Offer,
        header: &Header,
        shared: &Secret,
        nonces: [&[u8]; 2],
        halves: [Vec<u8>; 2],
    ) -> Option<Self> {
        let hash = offer.hash;
        let (ours, theirs) = (&header.ours[..], &header.theirs[..]);
        let root = hash.keyed(&config.secret, &nonces);
        let derive = hash.keyed(&root, &[shared, ours, theirs, &[0]]);
        let prove = hash.keyed(&root, &[&derive, shared, ours, theirs, &[1]]);
        let hide = hash.keyed(&root, &[&prove, shared, ours, theirs, &[2]]);
        let need = offer.cipher.key();
        let key = if need > hide.len() {
            // RFC 2409, appendix B: the first round is made of a zero and nothing before it.
            let mut out: Secret = hash.keyed(&hide, &[&[0]]);
            let mut last = out.clone();
            while out.len() < need {
                last = hash.keyed(&hide, &[&last]);
                out.extend_from_slice(&last);
            }
            out
        } else {
            hide
        };
        let block = offer.cipher.block();
        let mut last = hash.of(&[&halves[0], &halves[1]]);
        last.truncate(block);
        Some(Self {
            derive,
            prove,
            blocks: Blocks {
                key: Key::new(offer.cipher, key.get(..need)?)?,
                block,
                last,
            },
            root,
            halves,
        })
    }

    /// What the initiator or the responder sends to show that it knows the secret.
    fn proof(
        &self,
        hash: Hash,
        header: &Header,
        offer: &[u8],
        identity: &[u8],
        initiator: bool,
    ) -> Secret {
        let [ours, theirs] = &self.halves;
        let cookies = [&header.ours[..], &header.theirs[..]];
        let parts: [&[u8]; 6] = if initiator {
            [ours, theirs, cookies[0], cookies[1], offer, identity]
        } else {
            [theirs, ours, cookies[1], cookies[0], offer, identity]
        };
        hash.keyed(&self.root, &parts)
    }
}

impl Agreement {
    /// A number for a message of ours.
    fn number(&mut self) -> u32 {
        loop {
            let number = number();
            if self.numbers.insert(number) {
                return number;
            }
        }
    }

    /// Whether a message with this number may count: a number is used once.
    fn takes(&mut self, number: u32) -> bool {
        self.numbers.len() < MOST_NUMBERS && self.numbers.insert(number)
    }

    fn worn(&self, now: Instant) -> bool {
        now.duration_since(self.made) >= self.life * 4 / 5 || self.numbers.len() >= MOST_NUMBERS / 2
    }

    fn header(&self, exchange: u8, message: u32) -> Header {
        Header {
            next: HASH,
            exchange,
            message,
            ..self.header
        }
    }

    fn blocks(&self, message: u32) -> Blocks {
        let hash = self.offer.hash;
        let mut last = hash.of(&[&self.blocks.last, &message.to_be_bytes()]);
        last.truncate(self.blocks.block);
        Blocks {
            last,
            ..self.blocks.clone()
        }
    }

    /// Puts the check in front of the payloads and encrypts them.
    fn seal(
        &self,
        exchange: u8,
        message: u32,
        blocks: &mut Blocks,
        nonces: &[u8],
        payloads: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        let rest = wire::build(payloads);
        let check = self
            .offer
            .hash
            .keyed(&self.prove, &[&message.to_be_bytes(), nonces, &rest]);
        let mut body = wire::build(&[(HASH, check.to_vec())]);
        body[0] = payloads.first().map_or(0, |(kind, _)| *kind);
        body.extend(rest);
        blocks.encrypt(self.header(exchange, message), body)
    }

    /// The bytes after the check, when that is right.
    fn checked<'a>(
        &self,
        header: &Header,
        plain: &'a [u8],
        nonces: &[u8],
    ) -> Option<(Vec<Payload<'a>>, usize)> {
        let payloads = wire::chain(header.next, plain)?;
        let first = payloads.first().filter(|first| first.kind == HASH)?;
        let end = payloads.last()?.end;
        let check = self.offer.hash.keyed(
            &self.prove,
            &[
                &header.message.to_be_bytes(),
                nonces,
                plain.get(first.end..end)?,
            ],
        );
        same(&check, first.body).then_some((payloads, end))
    }

    fn keys(&self, spi: u32, nonces: &[u8], suite: Suite) -> Secret {
        let seed: [&[u8]; 3] = [&[ESP], &spi.to_be_bytes(), nonces];
        stretch(self.offer.hash, &self.derive, &seed, suite.keys())
    }

    fn pair(
        &self,
        suite: Suite,
        spis: (u32, u32),
        nonces: &[u8],
        now: Instant,
        life: Duration,
    ) -> Option<Pair> {
        let (ours, theirs) = spis;
        Pair::new(
            suite,
            (ours, &self.keys(ours, nonces, suite)),
            (theirs, &self.keys(theirs, nonces, suite)),
            now,
            life,
        )
    }
}

impl First {
    fn new(config: &Config, again: bool, now: Instant, out: &mut Vec<Output>) -> Self {
        Self::with(config, again, Old::No, now, out)
    }

    fn with(config: &Config, again: bool, old: Old, now: Instant, out: &mut Vec<Output>) -> Self {
        let header = Header {
            ours: *random::<8>(),
            theirs: [0; 8],
            next: SA,
            version: VERSION,
            exchange: MAIN,
            flags: 0,
            message: 0,
        };
        let transforms = offers(old != Old::No)
            .into_iter()
            .enumerate()
            .map(|(at, offer)| Transform {
                number: u8::try_from(at + 1).unwrap_or(u8::MAX),
                id: 1,
                attributes: offer_attributes(offer),
            })
            .collect();
        let offer = wire::write_proposal(&Proposal {
            number: 1,
            protocol: ISAKMP,
            spi: Vec::new(),
            transforms,
        });
        let mut payloads = vec![(SA, offer.clone())];
        for vendor in [RFC, DRAFT3, DRAFT2_LINE, DRAFT2, ALIVE] {
            payloads.push((VENDOR, vendor.to_vec()));
        }
        let data = header.message(&wire::build(&payloads));
        let to = SocketAddr::new(config.server, START);
        Self {
            header,
            step: Step::Choice,
            offer,
            nonce: random(),
            nat: None,
            alive: false,
            life: IKE_LIFE,
            pending: Pending {
                steady: true,
                ..Pending::new(to, data, now, out)
            },
            hint: None,
            meddled: false,
            again,
            old,
        }
    }

    fn choice(&mut self, payloads: &[Payload<'_>]) -> Option<Offer> {
        let proposals = wire::proposals(find(payloads, SA)?)?;
        let [proposal] = &proposals[..] else {
            return None;
        };
        let [transform] = &proposal.transforms[..] else {
            return None;
        };
        let offer = offers(self.old != Old::No).into_iter().find(|offer| {
            offer_attributes(*offer)
                .iter()
                .filter(|(kind, _)| *kind < 11 || *kind == 14)
                .all(|(kind, value)| transform.get(*kind) == Some(*value))
        })?;
        if offer.weak() && self.old == Old::Perhaps {
            self.old = Old::Doubtful;
            return None;
        }
        self.life = life(&transform.attributes, (11, 12), IKE_LIFE);
        let vendors: Vec<&[u8]> = payloads
            .iter()
            .filter(|payload| payload.kind == VENDOR)
            .map(|payload| payload.body)
            .collect();
        self.alive = vendors
            .iter()
            .any(|vendor| vendor.starts_with(&ALIVE[..14]));
        self.nat = if vendors.contains(&&RFC[..]) {
            Some(Nat::Rfc)
        } else {
            [DRAFT3, DRAFT2_LINE, DRAFT2]
                .iter()
                .any(|draft| vendors.contains(&&draft[..]))
                .then_some(Nat::Draft)
        };
        Some(offer)
    }

    /// Takes a message of the server. Gives the agreement when this was the last one.
    fn take(
        &mut self,
        config: &Config,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<Agreement> {
        match &self.step {
            Step::Choice => {
                if header.flags & ENCRYPTED != 0 || header.theirs == [0; 8] {
                    return None;
                }
                let payloads = wire::chain(header.next, body)?;
                let Some(offer) = self.choice(&payloads) else {
                    self.hint = Some(Fault::Ciphers);
                    return None;
                };
                let Some(nat) = self.nat else {
                    self.hint = Some(Fault::Udp);
                    return None;
                };
                self.header.theirs = header.theirs;
                let half = Box::new(Half::new(offer.group));
                let seen = |address: IpAddr, port: u16| {
                    let address = octets(address);
                    let cookies = [&self.header.ours[..], &self.header.theirs[..]];
                    offer
                        .hash
                        .of(&[cookies[0], cookies[1], &address, &port.to_be_bytes()])
                };
                let data = Header {
                    next: KEY,
                    ..self.header
                }
                .message(&wire::build(&[
                    (KEY, half.public.clone()),
                    (NONCE, self.nonce.to_vec()),
                    (nat.found(), seen(config.server, START)),
                    // Nobody has port 0. The server sees a NAT, whether there is one or not, and uses UDP.
                    (nat.found(), seen(config.local, 0)),
                ]));
                let to = SocketAddr::new(config.server, START);
                self.pending = Pending::new(to, data, now, out);
                self.hint = None;
                self.step = Step::Half(offer, half);
                None
            }
            Step::Half(offer, half) => {
                if header.flags & ENCRYPTED != 0 || header.theirs != self.header.theirs {
                    return None;
                }
                let offer = *offer;
                let payloads = wire::chain(header.next, body)?;
                let (theirs, nonce) = (find(&payloads, KEY)?, nonce(&payloads)?);
                let shared = half.agree(theirs)?;
                let halves = [half.public.clone(), theirs.to_vec()];
                let nonces = [&self.nonce[..], nonce];
                let mut fresh = Fresh::new(config, offer, &self.header, &shared, nonces, halves)?;
                let identity = config.identity();
                let proof = fresh.proof(offer.hash, &self.header, &self.offer, &identity, true);
                let mut payloads = vec![(IDENTITY, identity), (HASH, proof.to_vec())];
                if !self.again {
                    payloads.push(self.first_contact());
                }
                let body = wire::build(&payloads);
                let header = Header {
                    next: IDENTITY,
                    ..self.header
                };
                let data = fresh.blocks.encrypt(header, body);
                let to = SocketAddr::new(config.server, SHARED);
                self.pending = Pending::new(to, marked(&data), now, out);
                self.hint = None;
                self.step = Step::Proof(offer, Box::new(fresh));
                None
            }
            Step::Proof(offer, fresh) => {
                if header.theirs != self.header.theirs {
                    return None;
                }
                if header.flags & ENCRYPTED == 0 {
                    let half = find(&wire::chain(header.next, body)?, KEY)?;
                    self.meddled |= half != fresh.halves[1];
                    return None;
                }
                let (plain, blocks) = fresh.blocks.decrypt(body)?;
                let payloads = wire::chain(header.next, &plain)?;
                let (identity, proof) = (find(&payloads, IDENTITY)?, find(&payloads, HASH)?);
                let wanted = fresh.proof(offer.hash, &self.header, &self.offer, identity, false);
                if !same(&wanted, proof) {
                    return None;
                }
                Some(Agreement {
                    header: self.header,
                    offer: *offer,
                    derive: fresh.derive.clone(),
                    prove: fresh.prove.clone(),
                    blocks,
                    nat: self.nat?,
                    alive: self.alive,
                    made: now,
                    life: self.life,
                    numbers: BTreeSet::new(),
                    server: words(identity),
                })
            }
        }
    }

    /// Whatever the server still has of this machine is from before, and in the way.
    fn first_contact(&self) -> (u8, Vec<u8>) {
        let notice = wire::write_notice(&Notice {
            protocol: ISAKMP,
            kind: FIRST_CONTACT,
            spi: &[self.header.ours, self.header.theirs].concat(),
            data: &[],
        });
        (NOTICE, [&DOMAIN[..], &notice].concat())
    }

    /// True when it is time to offer old ciphers too: the server refused the others, or does not say anything.
    fn wants_less(&self, now: Instant) -> bool {
        self.old == Old::No
            && matches!(self.step, Step::Choice)
            && now >= self.pending.due
            && (matches!(self.hint, Some(Fault::Ciphers | Fault::Refused(_)))
                || self.pending.tries >= STRONG_TRIES)
    }

    /// Why it did not work, once it is clear that it does not.
    fn fault(&self) -> Fault {
        match (&self.hint, &self.step) {
            (_, Step::Proof(..)) if self.meddled => Fault::Silent,
            (Some(hint), _) => hint.clone(),
            (None, Step::Proof(..)) => Fault::Secret,
            (None, _) => Fault::Silent,
        }
    }
}

/// On the shared port four zeros tell IKE from ESP.
fn marked(data: &[u8]) -> Vec<u8> {
    [&[0; 4], data].concat()
}

fn number() -> u32 {
    // The first 255 numbers have a meaning of their own.
    u32::from_be_bytes(*random::<4>()) | 0x0100
}

impl Session {
    pub fn new(config: Config, now: Instant, out: &mut Vec<Output>) -> Self {
        let first = First::new(&config, false, now, out);
        Self {
            config,
            first: Some(first),
            agreement: None,
            quick: None,
            asked: Vec::new(),
            said: None,
            pairs: Vec::new(),
            fault: None,
            heard: now,
            sent: now,
            questioned: None,
            questions: 0,
            number: number(),
            retry: None,
            awake: false,
            awake_for_esp: false,
        }
    }

    /// Protects something else from now on, under the same agreement. Until the server took it, nothing can be sent.
    pub fn protect(&mut self, protect: Protect, now: Instant, out: &mut Vec<Output>) {
        self.config.protect = protect;
        for pair in &mut self.pairs {
            pair.replaced.get_or_insert(now);
        }
        self.ask(now, out);
    }

    pub fn state(&self) -> State {
        match (&self.fault, self.current()) {
            (Some(fault), _) => State::Down(fault.clone()),
            (None, Some(_)) => State::Up,
            (None, None) => State::Connecting,
        }
    }

    /// When the newest keys were agreed on.
    pub fn agreed(&self) -> Option<Instant> {
        self.current().map(|at| self.pairs[at].made)
    }

    /// How the server called itself when it proved that it knows the secret.
    pub fn server(&self) -> Option<&str> {
        Some(&self.agreement.as_ref()?.server)
    }

    /// What was agreed on, in words: the cipher, the check and the group of IKE, and the cipher and the check of ESP.
    pub fn ciphers(&self) -> Option<String> {
        let offer = self.agreement.as_ref()?.offer;
        let suite = self.pairs[self.current()?].suite();
        Some(format!(
            "IKE {:?} {:?} {:?}, ESP {:?} {:?}",
            offer.cipher, offer.hash, offer.group, suite.cipher, suite.check
        ))
    }

    /// True when something in use can be broken by somebody who really wants to.
    pub fn weak(&self) -> bool {
        self.agreement
            .as_ref()
            .is_some_and(|agreement| agreement.offer.weak())
            || self
                .current()
                .is_some_and(|at| self.pairs[at].suite().weak())
    }

    /// The most bytes that ESP adds to a packet.
    pub fn overhead(weak: bool) -> usize {
        let all = suites(weak).into_iter().map(Suite::overhead);
        all.max().unwrap_or(0)
    }

    fn current(&self) -> Option<usize> {
        self.pairs.iter().rposition(|pair| pair.replaced.is_none())
    }

    /// Protects something for the server. Without keys it is dropped, as on any network.
    pub fn send(&mut self, protocol: u8, data: &[u8], now: Instant, out: &mut Vec<Output>) {
        if self.fault.is_some() {
            return;
        }
        let Some(at) = self.current() else {
            return;
        };
        if let Some(data) = self.pairs[at].seal(protocol, data) {
            self.shared(data, now, out);
        }
    }

    fn shared(&mut self, data: Vec<u8>, now: Instant, out: &mut Vec<Output>) {
        self.sent = now;
        out.push(Output::Send {
            to: SocketAddr::new(self.config.server, SHARED),
            data,
        });
    }

    /// Takes a datagram. What does not prove to be from the server changes nothing that works.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant, out: &mut Vec<Output>) {
        if from.ip() != self.config.server || self.fault.is_some() {
            return;
        }
        let ike = match (from.port(), data.strip_prefix(&[0; 4])) {
            (START, _) => data,
            (SHARED, Some(ike)) => ike,
            (SHARED, None) => {
                self.open(data, now, out);
                return;
            }
            _ => return,
        };
        let Some((header, body)) = wire::open(ike) else {
            return;
        };
        if header.version >> 4 != VERSION >> 4 {
            return;
        }
        if self
            .first
            .as_ref()
            .is_some_and(|first| first.header.ours == header.ours)
        {
            self.agree(&header, body, now, out);
            return;
        }
        if header.exchange == MAIN && header.theirs == [0; 8] {
            self.invited(now, out);
            return;
        }
        let ours = self.agreement.as_ref().is_some_and(|agreement| {
            (agreement.header.ours, agreement.header.theirs) == (header.ours, header.theirs)
        });
        if !ours || header.flags & ENCRYPTED == 0 {
            return;
        }
        // Without an answer to its last word the server repeats itself, which is fine.
        let _ = match header.exchange {
            QUICK => self.quick(&header, body, now, out),
            INFORMATION => self.informed(&header, body, now, out),
            _ => None,
        };
    }

    /// The server wants to agree on everything again. We start that ourselves, which it takes as well. Anybody can send
    /// this, so it does not count more than once in a while.
    fn invited(&mut self, now: Instant, out: &mut Vec<Output>) {
        let young = |agreement: &Agreement| now.duration_since(agreement.made) < AGAIN;
        if self.first.is_none()
            && self.current().is_some()
            && !self.agreement.as_ref().is_some_and(young)
            && self.retry.is_none_or(|retry| now >= retry)
        {
            self.first = Some(First::new(&self.config, true, now, out));
        }
    }

    fn open(&mut self, data: &[u8], now: Instant, out: &mut Vec<Output>) {
        let Some(spi) = data.get(..4) else {
            return;
        };
        let pair = self
            .pairs
            .iter_mut()
            .find(|pair| pair.ours().to_be_bytes() == spi);
        if let Some((protocol, data)) = pair.and_then(|pair| pair.open(data)) {
            self.hear(now);
            out.push(Output::Receive { protocol, data });
        }
    }

    fn hear(&mut self, now: Instant) {
        self.heard = now;
        self.questioned = None;
        self.questions = 0;
    }

    fn agree(&mut self, header: &Header, body: &[u8], now: Instant, out: &mut Vec<Output>) {
        let Some(first) = &mut self.first else {
            return;
        };
        if header.exchange == INFORMATION && header.flags & ENCRYPTED == 0 {
            let refused = wire::chain(header.next, body)
                .and_then(|payloads| find(&payloads, NOTICE))
                .and_then(|body| wire::notice(body.strip_prefix(&DOMAIN)?))
                .map(|notice| notice.kind)
                .filter(|kind| *kind < LAST_ERROR);
            // Anybody on the way can say this. After our proof it would mean another secret, and that is only concluded
            // from a server that keeps silent.
            if let Some(kind) = refused.filter(|_| !matches!(first.step, Step::Proof(..))) {
                first.hint = Some(match (&first.step, kind) {
                    (Step::Choice, NO_PROPOSAL) => Fault::Ciphers,
                    _ => Fault::Refused(kind),
                });
            }
            return;
        }
        if header.exchange != MAIN {
            return;
        }
        if let Some(agreement) = first.take(&self.config, header, body, now, out) {
            self.first = None;
            self.agreement = Some(agreement);
            self.hear(now);
            // Keys that were asked for under the old agreement will not come any more.
            self.quick = None;
            self.asked.clear();
            // Some servers forget the keys for ESP together with the agreement that they were made under.
            self.ask(now, out);
        } else if first.old == Old::Doubtful {
            // It may have slept through the offer without old ciphers, and prefer them for no reason.
            self.awake = true;
            self.first = Some(First::new(&self.config, first.again, now, out));
        }
    }

    /// Offers old ciphers too. When both sides know better ones, nobody on the way can take those out of this: the
    /// proof of the secret covers the whole offer.
    fn offer_less(&mut self, now: Instant, out: &mut Vec<Output>) {
        if let Some(first) = self
            .first
            .as_ref()
            .filter(|first| self.config.weak && first.wants_less(now))
        {
            let old = if self.awake || first.hint.is_some() {
                Old::Needed
            } else {
                Old::Perhaps
            };
            self.first = Some(First::with(&self.config, first.again, old, now, out));
        }
        // Under new ciphers a server can say that it has no new ones for ESP, and nobody on the way can say that for it.
        // Only one that is old already may do so by silence.
        let is_old = self
            .agreement
            .as_ref()
            .is_some_and(|agreement| agreement.offer.weak());
        if is_old
            && self.quick.as_ref().is_some_and(|quick| {
                quick.old == Old::No
                    && quick.pending.tries >= STRONG_TRIES
                    && now >= quick.pending.due
            })
        {
            let old = if self.awake_for_esp {
                Old::Needed
            } else {
                Old::Perhaps
            };
            self.ask_with(old, now, out);
        }
    }

    /// Asks for new keys for ESP.
    fn ask(&mut self, now: Instant, out: &mut Vec<Output>) {
        self.ask_with(Old::No, now, out);
    }

    fn ask_with(&mut self, old: Old, now: Instant, out: &mut Vec<Output>) {
        let Some(agreement) = &mut self.agreement else {
            return;
        };
        let (message, spi) = (agreement.number(), number());
        let nonce = random::<32>();
        let Protect::Transport {
            protocol,
            ours,
            theirs,
        } = self.config.protect;
        let nat = agreement.nat;
        let transforms = suites(old != Old::No)
            .into_iter()
            .enumerate()
            .map(|(at, suite)| suite_transform(at, suite, nat.transport()))
            .collect();
        let offer = wire::write_proposal(&Proposal {
            number: 1,
            protocol: ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms,
        });
        let (local, server) = (self.config.local, self.config.server);
        let mut blocks = agreement.blocks(message);
        let data = agreement.seal(
            QUICK,
            message,
            &mut blocks,
            &[],
            &[
                (SA, offer),
                (NONCE, nonce.to_vec()),
                (IDENTITY, address_identity(local, protocol, ours)),
                (IDENTITY, address_identity(server, protocol, theirs)),
                (nat.original(), original(local)),
                (nat.original(), original(server)),
            ],
        );
        let to = SocketAddr::new(server, SHARED);
        self.sent = now;
        self.quick = Some(Quick {
            message,
            blocks,
            nonce,
            spi,
            pending: Pending::new(to, marked(&data), now, out),
            old,
        });
    }

    fn quick(
        &mut self,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<()> {
        if let Some((message, said)) = &self.said
            && *message == header.message
        {
            let said = said.clone();
            self.shared(said, now, out);
            return None;
        }
        if self
            .quick
            .as_ref()
            .is_some_and(|quick| quick.message == header.message)
        {
            return self.answered(header, body, now, out);
        }
        match self
            .asked
            .iter()
            .position(|asked| asked.message == header.message)
        {
            Some(at) => self.confirmed(at, header, body, now, out),
            None => self.asked(header, body, now, out),
        }
    }

    /// Finds what the server chose among our offers.
    fn chosen(&self, offer: &[u8], weak: bool) -> Option<(Suite, u32, Transform, Proposal)> {
        let nat = self.agreement.as_ref()?.nat;
        let known = suites(weak);
        for proposal in wire::proposals(offer)? {
            if proposal.protocol != ESP {
                continue;
            }
            let spi = u32::from_be_bytes(proposal.spi.as_slice().try_into().ok()?);
            let found = proposal.transforms.iter().find_map(|transform| {
                let suite = known.iter().copied().find(|suite| {
                    let ours = suite_transform(0, *suite, nat.transport());
                    ours.id == transform.id
                        && ours
                            .attributes
                            .iter()
                            .filter(|(kind, _)| *kind > 2)
                            .all(|(kind, value)| transform.get(*kind) == Some(*value))
                })?;
                Some((suite, transform.clone()))
            });
            if let Some((suite, transform)) = found.filter(|_| spi > 255) {
                return Some((suite, spi, transform, proposal));
            }
        }
        None
    }

    fn answered(
        &mut self,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<()> {
        let (quick, agreement) = (self.quick.as_ref()?, self.agreement.as_ref()?);
        let (plain, mut blocks) = quick.blocks.decrypt(body)?;
        let (payloads, _) = agreement.checked(header, &plain, &quick.nonce[..])?;
        let nonce = nonce(&payloads)?;
        let Protect::Transport {
            protocol,
            ours,
            theirs: port,
        } = self.config.protect;
        if !about(&payloads, protocol, ours, port) {
            return None;
        }
        let (suite, theirs, transform, _) =
            self.chosen(find(&payloads, SA)?, quick.old != Old::No)?;
        if suite.weak() && quick.old == Old::Perhaps {
            // It is awake now, and may have slept through the offer without old ciphers.
            self.awake_for_esp = true;
            self.ask(now, out);
            return None;
        }
        let nonces: Secret = Zeroizing::new([&quick.nonce[..], nonce].concat());
        let mut lasts = life(&transform.attributes, (1, 2), ESP_LIFE);
        for payload in payloads.iter().filter(|payload| payload.kind == NOTICE) {
            let notice = payload.body.strip_prefix(&DOMAIN).and_then(wire::notice);
            if let Some(notice) = notice.filter(|notice| notice.kind == LIFETIME)
                && let Some(shorter) = wire::attributes(notice.data)
            {
                lasts = lasts.min(life(&shorter, (1, 2), ESP_LIFE));
            }
        }
        let pair = agreement.pair(suite, (quick.spi, theirs), &nonces, now, lasts)?;
        let check = agreement.offer.hash.keyed(
            &agreement.prove,
            &[&[0], &header.message.to_be_bytes(), &nonces],
        );
        let body = wire::build(&[(HASH, check.to_vec())]);
        let data = marked(&blocks.encrypt(agreement.header(QUICK, header.message), body));
        self.said = Some((header.message, data.clone()));
        self.quick = None;
        self.retry = None;
        self.shared(data, now, out);
        self.use_pair(pair, now);
        self.hear(now);
        Some(())
    }

    fn use_pair(&mut self, pair: Pair, now: Instant) {
        for old in &mut self.pairs {
            old.replaced.get_or_insert(now);
        }
        if self.pairs.len() == MOST_PAIRS {
            self.pairs.remove(0);
        }
        self.pairs.push(pair);
    }

    /// The server wants new keys.
    fn asked(
        &mut self,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<()> {
        let agreement = self.agreement.as_ref()?;
        let (plain, mut blocks) = agreement.blocks(header.message).decrypt(body)?;
        let (payloads, _) = agreement.checked(header, &plain, &[])?;
        let Protect::Transport {
            protocol,
            ours,
            theirs: port,
        } = self.config.protect;
        if find(&payloads, KEY).is_some()
            || !about(&payloads, protocol, port, ours)
            || !self.agreement.as_mut()?.takes(header.message)
        {
            return None;
        }
        let agreement = self.agreement.as_ref()?;
        let nonce = nonce(&payloads)?;
        let offer = find(&payloads, SA)?;
        let better = self.chosen(offer, false);
        let (suite, theirs, transform, proposal) =
            better.or_else(|| self.chosen(offer, self.config.weak))?;
        let (spi, ours) = (number(), random::<32>());
        let nonces: Secret = Zeroizing::new([nonce, &ours[..]].concat());
        let lasts = life(&transform.attributes, (1, 2), ESP_LIFE);
        let pair = agreement.pair(suite, (spi, theirs), &nonces, now, lasts)?;
        let offer = wire::write_proposal(&Proposal {
            spi: spi.to_be_bytes().to_vec(),
            transforms: vec![transform],
            ..proposal
        });
        let mut answer = vec![(SA, offer), (NONCE, ours.to_vec())];
        let repeated = payloads.iter().filter(|payload| payload.kind == IDENTITY);
        answer.extend(repeated.map(|payload| (IDENTITY, payload.body.to_vec())));
        let data = marked(&agreement.seal(QUICK, header.message, &mut blocks, nonce, &answer));
        if self.asked.len() == MOST_ANSWERED {
            self.asked.remove(0);
        }
        self.asked.push(Asked {
            message: header.message,
            blocks,
            nonces,
            pair: Some(pair),
            question: body.to_vec(),
            answer: data.clone(),
        });
        self.shared(data, now, out);
        self.hear(now);
        Some(())
    }

    fn confirmed(
        &mut self,
        at: usize,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<()> {
        let agreement = self.agreement.as_ref()?;
        let asked = &mut self.asked[at];
        if asked.question == body {
            let answer = asked.answer.clone();
            self.shared(answer, now, out);
            return None;
        }
        let (plain, _) = asked.blocks.decrypt(body)?;
        let payloads = wire::chain(header.next, &plain)?;
        let check = agreement.offer.hash.keyed(
            &agreement.prove,
            &[&[0], &header.message.to_be_bytes(), &asked.nonces],
        );
        if !same(&check, find(&payloads, HASH)?) {
            return None;
        }
        let pair = asked.pair.take()?;
        self.use_pair(pair, now);
        self.hear(now);
        Some(())
    }

    fn informed(
        &mut self,
        header: &Header,
        body: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Option<()> {
        let agreement = self.agreement.as_ref()?;
        let (plain, _) = agreement.blocks(header.message).decrypt(body)?;
        let (payloads, _) = agreement.checked(header, &plain, &[])?;
        let cookies = [header.ours, header.theirs].concat();
        if !self.agreement.as_mut()?.takes(header.message) {
            return None;
        }
        // An answer has the number of a question that is still open. An older one says nothing about now.
        let open = |notice: Notice<'_>| {
            let number = <[u8; 4]>::try_from(notice.data).map(u32::from_be_bytes);
            notice.spi == cookies
                && number.is_ok_and(|number| self.number.wrapping_sub(number) < self.questions)
        };
        let is_late = payloads
            .iter()
            .filter(|payload| payload.kind == NOTICE)
            .filter_map(|payload| wire::notice(payload.body.strip_prefix(&DOMAIN)?))
            .any(|notice| notice.kind == I_AM && !open(notice));
        if is_late {
            return None;
        }
        self.hear(now);
        let mut answered = false;
        for payload in &payloads[1..] {
            let Some(rest) = payload.body.strip_prefix(&DOMAIN) else {
                continue;
            };
            match payload.kind {
                NOTICE => {
                    let Some(notice) = wire::notice(rest) else {
                        continue;
                    };
                    match notice.kind {
                        // One message can ask it many times, and is answered once.
                        ARE_YOU_THERE if notice.spi == cookies && !answered => {
                            answered = true;
                            self.tell(I_AM, notice.data, now, out);
                        }
                        kind if kind < LAST_ERROR && self.quick.is_some() => {
                            if kind == NO_PROPOSAL
                                && self.config.weak
                                && self
                                    .quick
                                    .as_ref()
                                    .is_some_and(|quick| quick.old != Old::Needed)
                            {
                                self.ask_with(Old::Needed, now, out);
                                return None;
                            }
                            self.quick = None;
                            self.retry = Some(now + AGAIN);
                            if self.current().is_none() {
                                self.fault = Some(if kind == NO_PROPOSAL {
                                    Fault::Ciphers
                                } else {
                                    Fault::Refused(kind)
                                });
                            }
                        }
                        _ => {}
                    }
                }
                DELETE => self.deleted(rest),
                _ => {}
            }
        }
        Some(())
    }

    fn deleted(&mut self, body: &[u8]) {
        match body {
            [ESP, 4, _, _, spis @ ..] => {
                self.pairs
                    .retain(|pair| !spis.chunks(4).any(|spi| spi == pair.theirs().to_be_bytes()));
                if self.current().is_none() && self.quick.is_none() && self.first.is_none() {
                    self.fault = Some(Fault::Ended);
                }
            }
            // The keys for ESP live on without it. When they are old, everything is agreed on again.
            [ISAKMP, ..] => {
                self.agreement = None;
                self.quick = None;
                self.asked.clear();
                if self.current().is_none() {
                    self.fault = Some(Fault::Ended);
                }
            }
            _ => {}
        }
    }

    fn inform(&mut self, kind: u8, body: Vec<u8>, now: Instant, out: &mut Vec<Output>) {
        if let Some(agreement) = &mut self.agreement {
            let message = agreement.number();
            let mut blocks = agreement.blocks(message);
            let payloads = [(kind, body)];
            let data = agreement.seal(INFORMATION, message, &mut blocks, &[], &payloads);
            self.shared(marked(&data), now, out);
        }
    }

    fn tell(&mut self, kind: u16, data: &[u8], now: Instant, out: &mut Vec<Output>) {
        let Some(agreement) = &self.agreement else {
            return;
        };
        let spi = [agreement.header.ours, agreement.header.theirs].concat();
        let notice = wire::write_notice(&Notice {
            protocol: ISAKMP,
            kind,
            spi: &spi,
            data,
        });
        self.inform(NOTICE, [&DOMAIN[..], &notice].concat(), now, out);
    }

    fn old(&self, at: usize, now: Instant) -> bool {
        let pair = &self.pairs[at];
        pair.worn() || now.duration_since(pair.made) >= pair.life * 4 / 5
    }

    /// Called a few times a second.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.fault.is_some() {
            return;
        }
        self.pairs.retain(|pair| {
            pair.replaced
                .is_none_or(|since| now.duration_since(since) < OVERLAP)
                && now.duration_since(pair.made) < pair.life
        });
        if self
            .agreement
            .as_ref()
            .is_some_and(|agreement| now.duration_since(agreement.made) >= agreement.life)
        {
            // Nothing new is made under it any more. The keys for ESP end in their own time.
            self.agreement = None;
            self.quick = None;
            self.asked.clear();
        }
        self.offer_less(now, out);
        if let Some(first) = &mut self.first {
            // Whoever said no has not proven to be the server, so it gets a second chance to say yes.
            let refused =
                first.hint.is_some() && now >= first.pending.due && first.pending.tries > 1;
            if refused || !first.pending.tick(now, out) {
                let fault = first.fault();
                self.first = None;
                self.failed(fault, now);
            }
        }
        if let Some(quick) = &mut self.quick
            && !quick.pending.tick(now, out)
        {
            self.quick = None;
            self.failed(Fault::Silent, now);
        }
        if self.fault.is_none() {
            self.replace(now, out);
            self.watch(now, out);
        }
    }

    /// Something could not be agreed on. While older keys work it is tried again later.
    fn failed(&mut self, fault: Fault, now: Instant) {
        if self.current().is_none() {
            self.fault = Some(fault);
        } else {
            self.retry = Some(now + AGAIN);
        }
    }

    fn replace(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.first.is_some()
            || self.quick.is_some()
            || self.retry.is_some_and(|retry| now < retry)
        {
            return;
        }
        let Some(at) = self.current() else {
            self.fault = Some(Fault::Lost);
            return;
        };
        let due = self.old(at, now);
        match &self.agreement {
            Some(agreement) if !agreement.worn(now) => {
                if due {
                    self.ask(now, out);
                }
            }
            Some(_) => self.first = Some(First::new(&self.config, true, now, out)),
            None if due => self.first = Some(First::new(&self.config, true, now, out)),
            None => {}
        }
    }

    fn watch(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.agreement.is_none() && self.pairs.is_empty() {
            return;
        }
        if now.duration_since(self.sent) >= KEEP {
            self.shared(vec![0xff], now, out);
        }
        let asks = self
            .agreement
            .as_ref()
            .is_some_and(|agreement| agreement.alive);
        let due = match self.questioned {
            Some(asked) => now.duration_since(asked) >= ANSWER,
            None => now.duration_since(self.heard) >= QUIET,
        };
        if !asks || !due {
            return;
        }
        if self.questions == QUESTIONS {
            self.fault = Some(Fault::Lost);
            return;
        }
        self.questions += 1;
        self.questioned = Some(now);
        self.number = self.number.wrapping_add(1);
        let data = self.number.to_be_bytes();
        self.tell(ARE_YOU_THERE, &data, now, out);
    }

    /// Asks the server at once whether it is still there: the machine slept, or something else is wrong.
    pub fn renew(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.current().is_some() && self.questions == 0 {
            self.questions = 1;
            self.questioned = Some(now);
            self.number = self.number.wrapping_add(1);
            let data = self.number.to_be_bytes();
            self.tell(ARE_YOU_THERE, &data, now, out);
        }
    }

    /// Says goodbye.
    pub fn close(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.fault.is_some() {
            return;
        }
        let spis: Vec<u32> = self.pairs.iter().map(Pair::ours).collect();
        for spi in spis {
            let body = [&DOMAIN[..], &[ESP, 4, 0, 1], &spi.to_be_bytes()].concat();
            self.inform(DELETE, body, now, out);
        }
        if let Some(agreement) = &self.agreement {
            let head = agreement.header;
            let body = [&DOMAIN[..], &[ISAKMP, 16, 0, 1], &head.ours, &head.theirs].concat();
            self.inform(DELETE, body, now, out);
        }
        self.fault = Some(Fault::Closed);
    }
}
