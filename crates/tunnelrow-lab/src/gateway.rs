//! A server for L2TP over `IPsec` with one client: the other side of IKE, L2TP and PPP, as short as it can be. It is
//! written apart from the client and shares only the ciphers and the shape of messages with it. Real servers are in
//! `live/l2tp`.

use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tunnelrow_ipsec::esp::{Pair, Suite};
use tunnelrow_ipsec::suite::{Cipher, Group, Half, Hash, Key, Secret, random};
use tunnelrow_ipsec::wire::{self, Header, Proposal};

/// From the environment, for tests outside of this program, or else new each time.
pub static SECRET: LazyLock<String> = LazyLock::new(|| given("SECRET"));
pub const USER: &str = "eva";
pub static PASSWORD: LazyLock<String> = LazyLock::new(|| given("PASSWORD"));

const HASH: Hash = Hash::Sha1;
const UDP: u8 = 17;
const NAT: [u8; 16] = [
    0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f,
];

const DRAFT: [u8; 16] = [
    0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f, 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56,
];
const ALIVE: [u8; 16] = [
    0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00,
];
const DOMAIN: [u8; 4] = [0, 0, 0, 1];

fn given(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| format!("{:x}", u64::from_be_bytes(*random::<8>())))
}

#[derive(Default)]
struct Keys {
    root: Vec<u8>,
    derive: Vec<u8>,
    prove: Vec<u8>,
    hide: Vec<u8>,
    /// The end of the last message of the first agreement.
    last: Vec<u8>,
    halves: [Vec<u8>; 2],
}

struct Quick {
    message: u32,
    last: Vec<u8>,
    pair: Pair,
}

/// New keys that the server asked for: the message, the nonce, the number and the end of the question.
type Question = (u32, Vec<u8>, [u8; 4], Vec<u8>);

#[derive(Default)]
struct Call {
    theirs: [u8; 4],
    next: u16,
    wanted: u16,
    signed_in: bool,
    /// Which sides agreed on the link, and what it was about.
    link: u8,
    asks: Option<Asks>,
}

/// Which ciphers a server knows. The old ones are those of long ago.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Knows {
    New,
    Old,
    /// And it says nothing when none of them is offered.
    OldInSilence,
    /// It takes an old one whenever that is offered.
    Both,
}

/// How a server wants to see the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// MS-CHAPv2, in which it proves that it knows the password too.
    Microsoft,
    Plain,
    /// The plain one first, and the other when the client wants that.
    Both,
    Nothing,
}

/// One thing that a server does wrong, everything else being right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrong {
    /// It takes a group that nobody offered.
    Group,
    /// It does not say that it knows `IPsec` in UDP.
    NoUdp,
    /// Its nonce is too long.
    LongNonce,
    /// Its nonce is too short, in the first agreement or in the one for ESP.
    Nonce,
    EspNonce,
    /// It does not know the secret.
    Proof,
    /// The check of what it says is wrong.
    Check,
    /// It says something without encryption.
    Open,
    /// It answers for another port, another protocol, or does not say for what.
    Port,
    Protocol,
    Nothing,
    /// It takes tunnel mode, which nobody offered.
    Mode,
    /// Its number for ESP is one of those with a meaning of their own.
    Number,
    /// What it sends inside comes from another port, or goes to one.
    From,
    To,
    /// It takes 3DES that nobody offered, for IKE or for ESP.
    OldIke,
    OldEsp,
    /// It refuses the ciphers for ESP with a reason that has nothing to do with them.
    Reason,
    /// Its last word about the password has another number than the question.
    Answer,
}

pub struct Gateway {
    pub wrong: Option<Wrong>,
    /// What it knows for ESP, when that is something else, and whether it uses something old there.
    esp: Option<(Knows, bool)>,
    /// So many questions for keys of ESP get no answer.
    pub esp_sleeps: u32,
    pub asks: Asks,
    /// The last question about the password.
    challenge: [u8; 16],
    /// In which way each password came.
    pub logins: Vec<Asks>,
    /// The password that it takes, when that is another one.
    pub password: Option<String>,
    /// It hears nothing of IKE.
    pub deaf: Option<()>,
    /// How many seconds an agreement of IKE lives.
    pub ike_life: Option<u32>,
    /// What it hands out.
    pub address: Ipv4Addr,
    pub dns: Ipv4Addr,
    offer: Vec<u8>,
    keys: Keys,
    quick: Option<Quick>,
    pair: Option<Pair>,
    call: Call,
    /// The port of the client inside.
    port: u16,
    /// A port whose tunnel is closed, and gets everything that still comes from there. For how long real servers do
    /// that is up to them, here it is for good.
    closed: Option<u16>,
    /// How often it still refuses the right password, because it holds an old connection.
    pub busy: u8,
    /// Speaks about NAT as it was before the RFC.
    pub draft: bool,
    /// Lets the keys of ESP live so many seconds.
    pub life: Option<u32>,
    /// Only takes the usual port of the client.
    pub strict: bool,
    knows: Knows,
    /// It uses old ciphers.
    old: bool,
    /// How often old ciphers were offered to it.
    pub offers_of_old: usize,
    /// So many messages get no answer.
    pub sleeps: u32,
    /// Answers the first message with this refusal.
    pub refuses: Option<u16>,
    /// How often a client started from the beginning.
    pub starts: usize,
    /// The client said that everything from before is over.
    pub first_contacts: usize,
    /// Every port inside that the client had.
    pub ports: std::collections::BTreeSet<u16>,
    /// So many control messages of L2TP do not arrive.
    pub loses: u32,
    /// What it was told, in order: the kinds of L2TP, and 0 for the end of PPP.
    pub told: Vec<u8>,
    /// How the client calls itself.
    pub identity: Vec<u8>,
    /// How often the client asked whether anybody is there.
    pub questions: u32,
    agreed: Option<Header>,
    asked: Option<Question>,
}

/// What comes out of the server: datagrams for the client from one of its ports, and packets of the client.
#[derive(Default)]
pub struct Said {
    pub datagrams: Vec<(u16, Vec<u8>)>,
    pub packets: Vec<Vec<u8>>,
}

fn body(payloads: &[wire::Payload<'_>], kind: u8) -> Option<Vec<u8>> {
    let found = payloads.iter().find(|payload| payload.kind == kind);
    found.map(|payload| payload.body.to_vec())
}

fn attributes(transform: &wire::Transform, wanted: &[(u16, u32)]) -> bool {
    wanted
        .iter()
        .all(|(kind, value)| transform.get(*kind) == Some(*value))
}

/// The proposal with only the transform that this server knows.
fn choose(offer: &[u8], id: u8, wanted: &[(u16, u32)]) -> Option<Proposal> {
    let mut proposal = wire::proposals(offer)?.into_iter().next()?;
    proposal
        .transforms
        .retain(|transform| transform.id == id && attributes(transform, wanted));
    proposal.transforms.truncate(1);
    (!proposal.transforms.is_empty()).then_some(proposal)
}

impl Gateway {
    pub fn new(address: Ipv4Addr, dns: Ipv4Addr) -> Self {
        Self {
            address,
            dns,
            offer: Vec::new(),
            keys: Keys::default(),
            quick: None,
            pair: None,
            call: Call::default(),
            port: 1701,
            closed: None,
            busy: 0,
            draft: false,
            life: None,
            strict: false,
            wrong: None,
            esp: None,
            esp_sleeps: 0,
            asks: Asks::Microsoft,
            challenge: [0; 16],
            logins: Vec::new(),
            password: None,
            deaf: None,
            ike_life: None,
            knows: Knows::New,
            old: false,
            offers_of_old: 0,
            sleeps: 0,
            refuses: None,
            starts: 0,
            first_contacts: 0,
            ports: std::collections::BTreeSet::new(),
            loses: 0,
            told: Vec::new(),
            identity: Vec::new(),
            questions: 0,
            agreed: None,
            asked: None,
        }
    }

    fn suite(&self) -> Suite {
        let cipher = if self.old {
            Cipher::TripleDes
        } else {
            Cipher::Aes256
        };
        Suite {
            cipher,
            check: HASH,
        }
    }

    fn esp_suite(&self) -> Suite {
        let is_old = self.esp.map_or(self.old, |(_, is_old)| is_old);
        Suite {
            cipher: if is_old {
                Cipher::TripleDes
            } else {
                Cipher::Aes256
            },
            check: HASH,
        }
    }

    fn block(&self) -> usize {
        self.suite().cipher.block()
    }

    /// The transform for ESP that this server knows, with its number.
    fn wanted(&self) -> (u8, Vec<(u16, u32)>) {
        let wrap = if self.draft { 61_444 } else { 4 };
        if self.esp_suite().weak() {
            (3, vec![(4, wrap), (5, 2)])
        } else {
            (12, vec![(4, wrap), (5, 2), (6, 256)])
        }
    }

    /// Something that the server says by itself.
    fn inform(&mut self, said: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let message = u32::from_be_bytes(*random::<4>());
        let payloads = wire::build(said);
        let mut check = HASH.keyed(&self.keys.prove, &[&message.to_be_bytes(), &payloads]);
        check[0] ^= u8::from(self.does(Wrong::Check));
        let mut whole = wire::build(&[(8, check.to_vec())]);
        whole[0] = said[0].0;
        whole.extend(payloads);
        let mut header = self.agreed.expect("it is connected");
        (header.exchange, header.message, header.next) = (5, message, 8);
        if self.does(Wrong::Open) {
            header.flags = 0;
            return [&[0; 4], &header.message(&whole)[..]].concat();
        }
        let data = self.encrypt(header, &self.start(message), whole);
        [&[0; 4], &data[..]].concat()
    }

    fn cookies(&self) -> Vec<u8> {
        let header = self.agreed.expect("it is connected");
        [header.ours, header.theirs].concat()
    }

    pub fn knows(&mut self, knows: Knows) {
        self.knows = knows;
        self.old = matches!(knows, Knows::Old | Knows::OldInSilence);
    }

    pub fn knows_for_esp(&mut self, knows: Knows) {
        let is_old = matches!(knows, Knows::Old | Knows::OldInSilence);
        self.esp = Some((knows, is_old));
    }

    pub fn uses_old_for_esp(&self) -> bool {
        self.esp_suite().weak()
    }

    /// Uses 3DES for ESP, whether that was offered or not.
    pub fn takes_old_esp(&mut self) {
        self.esp = Some((Knows::New, true));
    }

    fn does(&self, wrong: Wrong) -> bool {
        self.wrong == Some(wrong)
    }

    /// Says that it is there, as the answer to a question with this number.
    pub fn i_am(&mut self, number: u32) -> Said {
        let head = [&DOMAIN[..], &[1, 16, 0x8d, 0x29]].concat();
        let body = [head, self.cookies(), number.to_be_bytes().to_vec()].concat();
        let data = self.inform(&[(11, body)]);
        Said {
            datagrams: vec![(4500, data)],
            packets: Vec::new(),
        }
    }

    /// Forgets the tunnel that was closed.
    pub fn lets_go(&mut self) {
        self.closed = None;
    }

    /// Asks the client whether it is there, so many times in one message.
    pub fn are_you_there(&mut self, times: usize) -> Said {
        let body = [
            &DOMAIN[..],
            &[1, 16, 0x8d, 0x28],
            &self.cookies(),
            &[0, 0, 0, 9],
        ]
        .concat();
        let data = self.inform(&vec![(11, body); times]);
        Said {
            datagrams: vec![(4500, data)],
            packets: Vec::new(),
        }
    }

    /// Takes back the keys of ESP, or the whole agreement.
    pub fn delete(&mut self, everything: bool) -> Said {
        let body = if everything {
            [&DOMAIN[..], &[1, 16, 0, 1], &self.cookies()].concat()
        } else {
            let spi = self.pair.as_ref().map_or(0, Pair::ours);
            [&DOMAIN[..], &[3, 4, 0, 1], &spi.to_be_bytes()].concat()
        };
        let data = self.inform(&[(12, body)]);
        Said {
            datagrams: vec![(4500, data)],
            packets: Vec::new(),
        }
    }

    /// Asks for new keys, as a server does whose own clock is faster.
    pub fn new_keys(&mut self) -> Said {
        let message = u32::from_be_bytes(*random::<4>());
        let (nonce, spi) = (random::<32>().to_vec(), *random::<4>());
        let (id, attributes) = self.wanted();
        let offer = wire::write_proposal(&Proposal {
            number: 1,
            protocol: 3,
            spi: spi.to_vec(),
            transforms: vec![wire::Transform {
                number: 1,
                id,
                attributes,
            }],
        });
        let own = [1, 17, 6, 165, 10, 9, 9, 2];
        let [high, low] = self.port.to_be_bytes();
        let port = if self.does(Wrong::Port) { low ^ 1 } else { low };
        let payloads = wire::build(&[
            (1, offer),
            (10, nonce.clone()),
            (5, own.to_vec()),
            (5, vec![1, 17, high, port, 10, 2, 0, 2]),
        ]);
        let check = HASH.keyed(&self.keys.prove, &[&message.to_be_bytes(), &payloads]);
        let mut whole = wire::build(&[(8, check.to_vec())]);
        whole[0] = 1;
        whole.extend(payloads);
        let mut header = self.agreed.expect("it is connected");
        (header.exchange, header.message, header.next) = (32, message, 8);
        let data = self.encrypt(header, &self.start(message), whole);
        let last = data[data.len() - self.block()..].to_vec();
        self.asked = Some((message, nonce, spi, last));
        Said {
            datagrams: vec![(4500, [&[0; 4], &data[..]].concat())],
            packets: Vec::new(),
        }
    }

    /// The end of what [`Gateway::new_keys`] began.
    fn renewed(&mut self, mut header: Header, rest: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (message, nonce, spi, last) = self.asked.take()?;
        let mut plain = rest.to_vec();
        self.key().decrypt(&last, &mut plain).then_some(())?;
        let payloads = wire::chain(8, &plain)?;
        let theirs = wire::proposals(&body(&payloads, 1)?)?.first()?.spi.clone();
        let nonces = [&nonce[..], &body(&payloads, 10)?].concat();
        self.pair = Some(self.pair(&spi, &theirs, &nonces, now)?);
        let mut check = HASH.keyed(&self.keys.prove, &[&[0], &message.to_be_bytes(), &nonces]);
        check[0] ^= u8::from(self.does(Wrong::Check));
        header.next = 8;
        let whole = wire::build(&[(8, check.to_vec())]);
        Some(self.encrypt(header, &rest[rest.len() - self.block()..], whole))
    }

    fn pair(&self, ours: &[u8], theirs: &[u8], nonces: &[u8], now: Instant) -> Option<Pair> {
        let number = |spi: &[u8]| u32::from_be_bytes(spi.try_into().expect("four bytes"));
        Pair::new(
            self.esp_suite(),
            (number(ours), &self.keyed(ours, nonces)),
            (number(theirs), &self.keyed(theirs, nonces)),
            now,
            Duration::from_hours(1),
        )
    }

    fn informed(&mut self, header: Header, rest: &[u8]) -> Option<Vec<u8>> {
        let mut plain = rest.to_vec();
        self.key()
            .decrypt(&self.start(header.message), &mut plain)
            .then_some(())?;
        let payloads = wire::chain(8, &plain)?;
        let notice = body(&payloads, 11)?;
        // Are you there, and the answer to it.
        if notice.get(6..8)? != [0x8d, 0x28] {
            return None;
        }
        self.questions += 1;
        let mut answer = notice;
        answer[7] = 0x29;
        let answer = self.inform(&[(11, answer)]);
        Some(answer[4..].to_vec())
    }

    fn key(&self) -> Key {
        // Longer than one round of the hash, so it is stretched as RFC 2409 says in appendix B.
        let one = HASH.keyed(&self.keys.hide, &[&[0]]);
        let two = HASH.keyed(&self.keys.hide, &[&one]);
        let cipher = self.suite().cipher;
        Key::new(cipher, &[&one[..], &two[..]].concat()[..cipher.key()]).expect("a key")
    }

    fn start(&self, message: u32) -> Vec<u8> {
        HASH.of(&[&self.keys.last, &message.to_be_bytes()])[..self.block()].to_vec()
    }

    fn encrypt(&self, mut header: Header, last: &[u8], mut data: Vec<u8>) -> Vec<u8> {
        data.resize(data.len().next_multiple_of(self.block()), 0);
        assert!(self.key().encrypt(last, &mut data));
        header.flags = 1;
        header.message(&data)
    }

    /// Takes a datagram that came to one of the ports.
    pub fn take(&mut self, port: u16, data: &[u8], now: Instant) -> Said {
        let mut said = Said::default();
        let ike = match (port, data.strip_prefix(&[0; 4])) {
            (500, _) => Some(data),
            (_, Some(ike)) => Some(ike),
            _ => None,
        };
        if self.deaf.is_some() && ike.is_some() {
            return said;
        }
        if let Some(data) = ike {
            if let Some(mut answer) = self.agree(data, now) {
                if port != 500 {
                    answer.splice(..0, [0; 4]);
                }
                said.datagrams.push((port, answer));
            }
        } else if let Some((UDP, inner)) = self.pair.as_mut().and_then(|pair| pair.open(data))
            && let Some((head, inner)) = inner.split_first_chunk::<8>()
        {
            self.port = u16::from_be_bytes([head[0], head[1]]);
            self.ports.insert(self.port);
            let _ = self.tunnel(inner, &mut said);
        }
        said
    }

    /// Answers the first message.
    fn choice(&mut self, mut header: Header, offer: Vec<u8>) -> Option<Vec<u8>> {
        self.starts += 1;
        self.offer = offer;
        let has_old = choose(&self.offer, 1, &[(1, 5), (4, 2)]).is_some();
        self.old = matches!(self.knows, Knows::Old | Knows::OldInSilence);
        self.offers_of_old += usize::from(has_old);
        if self.knows == Knows::Both {
            self.old = has_old;
        }
        let wanted = if self.old {
            vec![(1, 5), (2, 2), (4, 2), (3, 1)]
        } else {
            vec![(1, 7), (14, 256), (2, 2), (4, 14), (3, 1)]
        };
        let mut chosen = choose(&self.offer, 1, &wanted);
        if let Some(life) = self.ike_life
            && let Some(chosen) = &mut chosen
        {
            let attributes = &mut chosen.transforms[0].attributes;
            attributes.retain(|(kind, _)| *kind != 12);
            attributes.push((12, life));
        }
        if self.does(Wrong::OldIke) {
            self.old = true;
            // Everything after it is right.
            self.esp = Some((Knows::New, false));
            if let Some(chosen) = &mut chosen {
                chosen.transforms[0].attributes =
                    vec![(1, 5), (2, 2), (4, 2), (3, 1), (11, 1), (12, 28_800)];
            }
        }
        if let Some(code) = self.refuses.or(chosen.is_none().then_some(14)) {
            let [high, low] = code.to_be_bytes();
            (header.exchange, header.next) = (5, 11);
            let said = [&DOMAIN[..], &[1, 0, high, low]].concat();
            let refusal = header.message(&wire::build(&[(11, said)]));
            return (self.knows != Knows::OldInSilence).then_some(refusal);
        }
        header.theirs = *random::<8>();
        header.next = 1;
        let mut chosen = chosen?;
        if self.does(Wrong::Group) {
            let attributes = &mut chosen.transforms[0].attributes;
            attributes.retain(|(kind, _)| *kind != 4);
            attributes.push((4, 2));
        }
        let udp = match self.draft {
            _ if self.does(Wrong::NoUdp) => [9; 16],
            true => DRAFT,
            false => NAT,
        };
        let payloads = [
            (1, wire::write_proposal(&chosen)),
            (13, udp.to_vec()),
            (13, ALIVE.to_vec()),
        ];
        Some(header.message(&wire::build(&payloads)))
    }

    fn agree(&mut self, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (mut header, rest) = wire::open(data)?;
        if self.sleeps > 0 {
            self.sleeps -= 1;
            return None;
        }
        match (header.exchange, header.flags & 1) {
            (2, 0) => {
                let payloads = wire::chain(header.next, rest)?;
                if let Some(offer) = body(&payloads, 1) {
                    return self.choice(header, offer);
                }
                let (theirs, nonce) = (body(&payloads, 4)?, body(&payloads, 10)?);
                let group = if self.old {
                    Group::Modp1024
                } else {
                    Group::Modp2048
                };
                let size = match self.wrong {
                    Some(Wrong::Nonce) => 7,
                    Some(Wrong::LongNonce) => 257,
                    _ => 32,
                };
                let (half, ours) = (Half::new(group), random::<257>()[..size].to_vec());
                let shared = half.agree(&theirs)?;
                let root = HASH.keyed(SECRET.as_bytes(), &[&nonce, &ours[..]]);
                let round = |before: &[u8], number: u8| {
                    let parts = [before, &shared, &header.ours, &header.theirs, &[number]];
                    HASH.keyed(&root, &parts).to_vec()
                };
                let derive = round(&[], 0);
                let prove = round(&derive, 1);
                let hide = round(&prove, 2);
                let last = HASH.of(&[&theirs, &half.public])[..self.block()].to_vec();
                self.keys = Keys {
                    root: root.to_vec(),
                    derive,
                    prove,
                    hide,
                    last,
                    halves: [theirs, half.public.clone()],
                };
                header.next = 4;
                let payloads = [(4, half.public), (10, ours.clone())];
                Some(header.message(&wire::build(&payloads)))
            }
            (2, _) => {
                let mut plain = rest.to_vec();
                if !self.key().decrypt(&self.keys.last, &mut plain) {
                    return None;
                }
                let payloads = wire::chain(header.next, &plain)?;
                let (identity, proof) = (body(&payloads, 5)?, body(&payloads, 8)?);
                self.first_contacts += usize::from(body(&payloads, 11).is_some());
                let [theirs, ours] = &self.keys.halves;
                let check = |halves: [&[u8]; 2], cookies: [&[u8]; 2], identity: &[u8]| {
                    let [a, b] = halves;
                    let parts = [a, b, cookies[0], cookies[1], &self.offer, identity];
                    HASH.keyed(&self.keys.root, &parts).to_vec()
                };
                let cookies = [&header.ours[..], &header.theirs[..]];
                if check([theirs, ours], cookies, &identity) != proof {
                    return None;
                }
                let own = [1, 0, 0, 0, 10, 9, 9, 2];
                let mut proof = check([ours, theirs], [cookies[1], cookies[0]], &own);
                proof[0] ^= u8::from(self.does(Wrong::Proof));
                header.next = 5;
                let last = &rest[rest.len() - self.block()..];
                let payloads = wire::build(&[(5, own.to_vec()), (8, proof)]);
                let answer = self.encrypt(header, last, payloads);
                self.keys.last = answer[answer.len() - self.block()..].to_vec();
                self.agreed = Some(header);
                self.identity = identity;
                Some(answer)
            }
            (5, 1) => self.informed(header, rest),
            (32, 1)
                if self
                    .asked
                    .as_ref()
                    .is_some_and(|asked| asked.0 == header.message) =>
            {
                self.renewed(header, rest, now)
            }
            (32, 1) => self.quick(header, rest, now),
            _ => None,
        }
    }

    fn keyed(&self, spi: &[u8], nonces: &[u8]) -> Secret {
        let mut out: Vec<u8> = Vec::new();
        let mut last: Vec<u8> = Vec::new();
        while out.len() < self.esp_suite().keys() {
            last = HASH
                .keyed(&self.keys.derive, &[&last, &[3], spi, nonces])
                .to_vec();
            out.extend(&last);
        }
        Secret::new(out)
    }

    fn quick(&mut self, mut header: Header, rest: &[u8], now: Instant) -> Option<Vec<u8>> {
        if self
            .quick
            .as_ref()
            .is_some_and(|quick| quick.message == header.message)
        {
            let quick = self.quick.take()?;
            let mut plain = rest.to_vec();
            self.key().decrypt(&quick.last, &mut plain);
            self.pair = Some(quick.pair);
            return None;
        }
        let mut plain = rest.to_vec();
        if !self.key().decrypt(&self.start(header.message), &mut plain) {
            return None;
        }
        let payloads = wire::chain(8, &plain)?;
        self.ports.extend(
            body(&payloads, 5)
                .and_then(|named| Some(u16::from_be_bytes([*named.get(2)?, *named.get(3)?]))),
        );
        if self.strict && body(&payloads, 5)?[2..4] != 1701_u16.to_be_bytes() {
            let refused = [&DOMAIN[..], &[3, 0, 0, 18]].concat();
            return Some(self.inform(&[(11, refused)])[4..].to_vec());
        }
        if self.esp_sleeps > 0 {
            self.esp_sleeps -= 1;
            return None;
        }
        let (offer, nonce) = (body(&payloads, 1)?, body(&payloads, 10)?);
        // What was only wrong before is right again.
        self.esp = self.esp.filter(|esp| *esp != (Knows::New, true));
        if let Some((Knows::Both, is_old)) = &mut self.esp {
            *is_old = choose(&offer, 3, &[]).is_some();
        }
        self.offers_of_old += usize::from(choose(&offer, 3, &[]).is_some());
        let mut chosen = {
            let (id, wanted) = self.wanted();
            match choose(&offer, id, &wanted) {
                Some(chosen) => chosen,
                None if self.esp.map_or(self.knows, |(knows, _)| knows) == Knows::OldInSilence => {
                    return None;
                }
                None => {
                    let reason = if self.does(Wrong::Reason) { 18 } else { 14 };
                    let refused = [&DOMAIN[..], &[3, 0, 0, reason]].concat();
                    return Some(self.inform(&[(11, refused)])[4..].to_vec());
                }
            }
        };
        if self.does(Wrong::OldEsp) {
            self.takes_old_esp();
            let (id, attributes) = self.wanted();
            chosen.transforms[0].id = id;
            chosen.transforms[0].attributes = attributes;
        }
        let size = if self.does(Wrong::EspNonce) { 7 } else { 32 };
        let (ours, mut spi) = (random::<32>()[..size].to_vec(), *random::<4>());
        if self.does(Wrong::Number) {
            spi = [0, 0, 0, 255];
        }
        if self.does(Wrong::Mode) {
            let attributes = &mut chosen.transforms[0].attributes;
            attributes.retain(|(kind, _)| *kind != 4);
            attributes.push((4, 3));
        }
        let theirs = std::mem::replace(&mut chosen.spi, spi.to_vec());
        let nonces = [&nonce, &ours[..]].concat();
        let pair = self.pair(&spi, &theirs, &nonces, now)?;
        let mut answer = vec![(1, wire::write_proposal(&chosen)), (10, ours.clone())];
        let named = payloads.iter().filter(|payload| payload.kind == 5);
        answer.extend(named.map(|payload| (5, payload.body.to_vec())));
        match self.wrong {
            Some(Wrong::Port) => answer[2].1[3] ^= 1,
            Some(Wrong::Protocol) => answer[3].1[1] = 6,
            Some(Wrong::Nothing) => answer.truncate(2),
            _ => {}
        }
        if let Some(life) = self.life {
            let attributes = wire::write_attributes(&[(1, 1), (2, life)]);
            let head = [&DOMAIN[..], &[3, 0, 0x60, 0]].concat();
            answer.push((11, [head, attributes].concat()));
        }
        let answer = wire::build(&answer);
        let message = header.message.to_be_bytes();
        let mut check = HASH.keyed(&self.keys.prove, &[&message, &nonce, &answer]);
        check[0] ^= u8::from(self.does(Wrong::Check));
        let mut whole = wire::build(&[(8, check.to_vec())]);
        whole[0] = 1;
        whole.extend(answer);
        header.next = 8;
        let data = self.encrypt(header, &rest[rest.len() - self.block()..], whole);
        self.quick = Some(Quick {
            message: header.message,
            last: data[data.len() - self.block()..].to_vec(),
            pair,
        });
        Some(data)
    }

    fn protect(&mut self, data: &[u8], said: &mut Said) {
        let length = u16::try_from(data.len() + 8).expect("a small message");
        let [high, low] = length.to_be_bytes();
        let [one, mut two] = self.port.to_be_bytes();
        two ^= u8::from(self.does(Wrong::To));
        let from = 0xa5 ^ u8::from(self.does(Wrong::From));
        let inner = [&[6, from, one, two, high, low, 0, 0], data].concat();
        if let Some(data) = self.pair.as_mut().and_then(|pair| pair.seal(UDP, &inner)) {
            said.datagrams.push((4500, data));
        }
    }

    fn control(&mut self, values: &[(u8, &[u8])], session: bool, said: &mut Said) {
        let mut data = vec![0xc8, 2, 0, 0];
        data.extend(&self.call.theirs[..2]);
        data.extend(if session {
            [self.call.theirs[2], self.call.theirs[3]]
        } else {
            [0, 0]
        });
        data.extend(self.call.next.to_be_bytes());
        data.extend(self.call.wanted.to_be_bytes());
        for (kind, value) in values {
            let length = u8::try_from(value.len() + 6).expect("a small value");
            data.extend([0x80, length, 0, 0, 0, *kind]);
            data.extend(*value);
        }
        self.call.next += u16::from(!values.is_empty());
        let length = u16::try_from(data.len()).expect("a small message");
        data[2..4].copy_from_slice(&length.to_be_bytes());
        self.protect(&data, said);
    }

    fn frame(&mut self, protocol: u16, data: &[u8], said: &mut Said) {
        let head = [&[0, 2][..], &self.call.theirs, &[0xff, 3]].concat();
        self.protect(&[&head, &protocol.to_be_bytes()[..], data].concat(), said);
    }

    fn message(&mut self, protocol: u16, code: u8, id: u8, data: &[u8], said: &mut Said) {
        let length = u16::try_from(data.len() + 4).expect("a small message");
        let [high, low] = length.to_be_bytes();
        let data = [&[code, id, high, low], data].concat();
        self.frame(protocol, &data, said);
    }

    fn tunnel(&mut self, data: &[u8], said: &mut Said) -> Option<()> {
        if data.first()? & 0x80 == 0 {
            return self.ppp(data.get(8..)?, said);
        }
        let number = u16::from_be_bytes([*data.get(8)?, *data.get(9)?]);
        let mut values = data.get(12..)?;
        if values.is_empty() {
            return None;
        }
        let mut found = std::collections::BTreeMap::new();
        while let [_, length, _, _, _, kind, ..] = values {
            found.insert(*kind, values.get(6..usize::from(*length))?);
            values = &values[usize::from(*length)..];
        }
        let kind = *found.get(&0)?.get(1)?;
        if self.loses > 0 {
            self.loses -= 1;
            return None;
        }
        self.told.push(kind);
        if kind == 1 && self.closed != Some(self.port) {
            self.call = Call::default();
            self.call.theirs[..2].copy_from_slice(found.get(&9)?);
        }
        if self.closed == Some(self.port) {
            return None;
        }
        if number != self.call.wanted {
            return None;
        }
        self.call.wanted += 1;
        match kind {
            1 => self.control(
                &[(0, &[0, 2]), (2, &[1, 0]), (7, b"lab"), (9, &[0, 7])],
                false,
                said,
            ),
            10 => {
                self.call.theirs[2..].copy_from_slice(found.get(&14)?);
                self.control(&[(0, &[0, 11]), (14, &[0, 9])], true, said);
            }
            12 => {
                self.control(&[], false, said);
                self.begin_link(self.asks, said);
            }
            4 => {
                self.control(&[], false, said);
                self.closed = Some(self.port);
            }
            _ => self.control(&[], false, said),
        }
        Some(())
    }

    /// Says what the link has to be like. A client that is connected begins again with this.
    pub fn starts_over(&mut self, asks: Asks) -> Said {
        let mut said = Said::default();
        self.asks = asks;
        (self.call.link, self.call.signed_in) = (0, false);
        self.begin_link(asks, &mut said);
        said
    }

    fn begin_link(&mut self, asks: Asks, said: &mut Said) {
        self.call.asks = Some(asks);
        let wish: &[u8] = match asks {
            Asks::Microsoft => &[3, 5, 0xc2, 0x23, 0x81],
            Asks::Plain | Asks::Both => &[3, 4, 0xc0, 0x23],
            Asks::Nothing => &[],
        };
        let wishes = [&[1, 4, 5, 0x78], wish, &[5, 6, 1, 2, 3, 4]].concat();
        self.message(0xc021, 1, 1, &wishes, said);
    }

    /// Asks for the password once both sides agreed on the link.
    fn agreed_link(&mut self, side: u8, said: &mut Said) {
        let before = self.call.link;
        self.call.link |= side;
        if before == 3 || self.call.link != 3 {
            return;
        }
        match self.call.asks {
            Some(Asks::Microsoft) => {
                self.challenge = *random::<16>();
                let question = [&[16], &self.challenge[..], b"lab"].concat();
                self.message(0xc223, 1, 5, &question, said);
            }
            Some(Asks::Nothing) => {
                self.call.signed_in = true;
                self.message(0x8021, 1, 1, &[3, 6, 10, 255, 255, 0], said);
            }
            _ => {}
        }
    }

    fn ppp(&mut self, data: &[u8], said: &mut Said) -> Option<()> {
        let (protocol, data) = data.split_first_chunk::<2>()?;
        let protocol = u16::from_be_bytes(*protocol);
        if protocol == 0x21 {
            if self.call.signed_in {
                said.packets.push(data.to_vec());
            }
            return Some(());
        }
        let [code, id, _, _, rest @ ..] = data else {
            return None;
        };
        match (protocol, code) {
            (0xc021, 1) => {
                self.message(0xc021, 2, *id, rest, said);
                self.agreed_link(1, said);
            }
            (0xc021, 2) => self.agreed_link(2, said),
            (0xc021, 5) => {
                self.told.push(0);
                self.message(0xc021, 6, *id, &[], said);
            }
            (0xc021, 3) if self.asks == Asks::Both => self.begin_link(Asks::Microsoft, said),
            // As pppd does.
            (0xc021, 3) => self.message(0xc021, 5, 9, &[], said),
            (0xc223, 2) => {
                self.logins.push(Asks::Microsoft);
                let (ours, response) = (rest.get(1..17)?, rest.get(25..49)?);
                let password = self.password.as_ref().unwrap_or(&PASSWORD);
                let (right, proof) =
                    tunnelrow_l2tp::for_a_test(USER, password, &self.challenge, ours);
                self.call.signed_in = right[24..48] == *response && self.busy == 0;
                self.busy = self.busy.saturating_sub(1);
                let id = id ^ u8::from(self.does(Wrong::Answer));
                if self.call.signed_in {
                    let proof = format!("S={proof} M=welcome");
                    self.message(0xc223, 3, id, proof.as_bytes(), said);
                    self.message(0x8021, 1, 1, &[3, 6, 10, 255, 255, 0], said);
                } else {
                    self.message(0xc223, 4, id, b"E=691 R=0", said);
                }
            }
            (0xc023, 1) => {
                let short = |text: &str| {
                    let length = u8::try_from(text.len()).expect("a short text");
                    [&[length], text.as_bytes()].concat()
                };
                self.logins.push(Asks::Plain);
                let password = self.password.as_ref().unwrap_or(&PASSWORD);
                let right = [short(USER), short(password)].concat();
                self.call.signed_in = rest == right && self.busy == 0;
                self.busy = self.busy.saturating_sub(1);
                let code = if self.call.signed_in { 2 } else { 3 };
                self.message(0xc023, code, *id, &[0], said);
                if code == 2 {
                    self.message(0x8021, 1, 1, &[3, 6, 10, 255, 255, 0], said);
                }
            }
            (0x8021, 1) => {
                let right = [
                    &[3, 6],
                    &self.address.octets()[..],
                    &[129, 6],
                    &self.dns.octets(),
                    &[131, 6],
                    &self.dns.octets(),
                ]
                .concat();
                let code = if rest == right { 2 } else { 3 };
                self.message(0x8021, code, *id, &right, said);
            }
            _ => {}
        }
        Some(())
    }

    /// Ends the call or the tunnel, for this reason.
    pub fn hangs_up(&mut self, call: bool, reason: &[u8]) -> Said {
        let mut said = Said::default();
        let kind: &[u8] = if call { &[0, 14] } else { &[0, 4] };
        self.control(&[(0, kind), (1, reason)], call, &mut said);
        said
    }

    /// Says anything at all inside PPP.
    pub fn says(&mut self, protocol: u16, code: u8, id: u8, data: &[u8]) -> Said {
        let mut said = Said::default();
        self.message(protocol, code, id, data, &mut said);
        said
    }

    /// Bytes without any sense, with the right keys: in L2TP, in its control messages, in PPP or in IKE.
    pub fn babbles(&mut self, place: u8, data: &[u8]) -> Said {
        let mut said = Said::default();
        let to = self.call.theirs;
        match place {
            0 => self.protect(data, &mut said),
            1 => {
                let number = self.call.next.to_be_bytes();
                let head = [&[0x88, 2], &to[..2], &[0, 0], &number, &[0, 4]].concat();
                self.protect(&[&head, data].concat(), &mut said);
            }
            2 => self.protect(&[&[0, 2], &to[..], data].concat(), &mut said),
            _ => {
                let kind = 11 + (place & 1);
                let body = [&DOMAIN[..], data].concat();
                let data = self.inform(&[(kind, body)]);
                said.datagrams.push((4500, data));
            }
        }
        said
    }

    /// Sends a packet into the VPN.
    pub fn enter(&mut self, packet: &[u8]) -> Said {
        let mut said = Said::default();
        if self.call.signed_in {
            self.frame(0x21, packet, &mut said);
        }
        said
    }
}
