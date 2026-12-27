//! A server for L2TP over `IPsec` with one client: the other side of IKE, L2TP and PPP, as short as it can be. It is
//! written apart from the client and shares only the ciphers and the shape of messages with it. Real servers are in
//! `live/l2tp`.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tunnelrow_ipsec::esp::{Pair, Suite};
use tunnelrow_ipsec::suite::{Cipher, Group, Half, Hash, Key, Secret, random};
use tunnelrow_ipsec::wire::{self, Header, Proposal};

pub const SECRET: &str = "a-shared-secret";
pub const USER: &str = "eva";
pub const PASSWORD: &str = "a-password";

const HASH: Hash = Hash::Sha1;
const CIPHER: Cipher = Cipher::Aes256;
const SUITE: Suite = Suite {
    cipher: Cipher::Aes256,
    check: Hash::Sha1,
};
const BLOCK: usize = 16;
const UDP: u8 = 17;
const NAT: [u8; 16] = [
    0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f,
];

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

#[derive(Default)]
struct Call {
    theirs: [u8; 4],
    next: u16,
    wanted: u16,
    signed_in: bool,
}

pub struct Gateway {
    address: Ipv4Addr,
    dns: Ipv4Addr,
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
        }
    }

    fn key(&self) -> Key {
        // Longer than one round of the hash, so it is stretched as RFC 2409 says in appendix B.
        let one = HASH.keyed(&self.keys.hide, &[&[0]]);
        let two = HASH.keyed(&self.keys.hide, &[&one]);
        Key::new(CIPHER, &[&one[..], &two[..]].concat()[..CIPHER.key()]).expect("a key")
    }

    fn start(&self, message: u32) -> Vec<u8> {
        HASH.of(&[&self.keys.last, &message.to_be_bytes()])[..BLOCK].to_vec()
    }

    fn encrypt(&self, mut header: Header, last: &[u8], mut data: Vec<u8>) -> Vec<u8> {
        data.resize(data.len().next_multiple_of(BLOCK), 0);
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
            let _ = self.tunnel(inner, &mut said);
        }
        said
    }

    fn agree(&mut self, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (mut header, rest) = wire::open(data)?;
        match (header.exchange, header.flags & 1) {
            (2, 0) => {
                let payloads = wire::chain(header.next, rest)?;
                if let Some(offer) = body(&payloads, 1) {
                    self.offer = offer;
                    header.theirs = *random::<8>();
                    let wanted = [(1, 7), (14, 256), (2, 2), (4, 14), (3, 1)];
                    let chosen = choose(&self.offer, 1, &wanted)?;
                    header.next = 1;
                    let payloads = [(1, wire::write_proposal(&chosen)), (13, NAT.to_vec())];
                    return Some(header.message(&wire::build(&payloads)));
                }
                let (theirs, nonce) = (body(&payloads, 4)?, body(&payloads, 10)?);
                let (half, ours) = (Half::new(Group::Modp2048), random::<32>());
                let shared = half.agree(&theirs)?;
                let root = HASH.keyed(SECRET.as_bytes(), &[&nonce, &ours[..]]);
                let round = |before: &[u8], number: u8| {
                    let parts = [before, &shared, &header.ours, &header.theirs, &[number]];
                    HASH.keyed(&root, &parts).to_vec()
                };
                let derive = round(&[], 0);
                let prove = round(&derive, 1);
                let hide = round(&prove, 2);
                let last = HASH.of(&[&theirs, &half.public])[..BLOCK].to_vec();
                self.keys = Keys {
                    root: root.to_vec(),
                    derive,
                    prove,
                    hide,
                    last,
                    halves: [theirs, half.public.clone()],
                };
                header.next = 4;
                let payloads = [(4, half.public), (10, ours.to_vec())];
                Some(header.message(&wire::build(&payloads)))
            }
            (2, _) => {
                let mut plain = rest.to_vec();
                if !self.key().decrypt(&self.keys.last, &mut plain) {
                    return None;
                }
                let payloads = wire::chain(header.next, &plain)?;
                let (identity, proof) = (body(&payloads, 5)?, body(&payloads, 8)?);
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
                let proof = check([ours, theirs], [cookies[1], cookies[0]], &own);
                header.next = 5;
                let last = &rest[rest.len() - BLOCK..];
                let payloads = wire::build(&[(5, own.to_vec()), (8, proof)]);
                let answer = self.encrypt(header, last, payloads);
                self.keys.last = answer[answer.len() - BLOCK..].to_vec();
                Some(answer)
            }
            (32, 1) => self.quick(header, rest, now),
            _ => None,
        }
    }

    fn keyed(&self, spi: &[u8], nonces: &[u8]) -> Secret {
        let mut out: Vec<u8> = Vec::new();
        let mut last: Vec<u8> = Vec::new();
        while out.len() < SUITE.keys() {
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
        let (offer, nonce) = (body(&payloads, 1)?, body(&payloads, 10)?);
        let mut chosen = choose(&offer, 12, &[(4, 4), (5, 2), (6, 256)])?;
        let (ours, spi) = (random::<32>(), *random::<4>());
        let theirs = std::mem::replace(&mut chosen.spi, spi.to_vec());
        let nonces = [&nonce, &ours[..]].concat();
        let number = |spi: &[u8]| u32::from_be_bytes(spi.try_into().expect("four bytes"));
        let pair = Pair::new(
            SUITE,
            (number(&spi), &self.keyed(&spi, &nonces)),
            (number(&theirs), &self.keyed(&theirs, &nonces)),
            now,
            Duration::from_hours(1),
        )?;
        let mut answer = vec![(1, wire::write_proposal(&chosen)), (10, ours.to_vec())];
        let named = payloads.iter().filter(|payload| payload.kind == 5);
        answer.extend(named.map(|payload| (5, payload.body.to_vec())));
        let answer = wire::build(&answer);
        let message = header.message.to_be_bytes();
        let check = HASH.keyed(&self.keys.prove, &[&message, &nonce, &answer]);
        let mut whole = wire::build(&[(8, check.to_vec())]);
        whole[0] = 1;
        whole.extend(answer);
        header.next = 8;
        let data = self.encrypt(header, &rest[rest.len() - BLOCK..], whole);
        self.quick = Some(Quick {
            message: header.message,
            last: data[data.len() - BLOCK..].to_vec(),
            pair,
        });
        Some(data)
    }

    fn protect(&mut self, data: &[u8], said: &mut Said) {
        let length = u16::try_from(data.len() + 8).expect("a small message");
        let [high, low] = length.to_be_bytes();
        let [one, two] = self.port.to_be_bytes();
        let inner = [&[6, 165, one, two, high, low, 0, 0], data].concat();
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
                let wishes = [1, 4, 5, 0x78, 3, 4, 0xc0, 0x23, 5, 6, 1, 2, 3, 4];
                self.message(0xc021, 1, 1, &wishes, said);
            }
            4 => {
                self.control(&[], false, said);
                self.closed = Some(self.port);
            }
            _ => self.control(&[], false, said),
        }
        Some(())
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
            (0xc021, 1) => self.message(0xc021, 2, *id, rest, said),
            (0xc023, 1) => {
                let short = |text: &str| {
                    let length = u8::try_from(text.len()).expect("a short text");
                    [&[length], text.as_bytes()].concat()
                };
                let right = [short(USER), short(PASSWORD)].concat();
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

    /// Sends a packet into the VPN.
    pub fn enter(&mut self, packet: &[u8]) -> Said {
        let mut said = Said::default();
        if self.call.signed_in {
            self.frame(0x21, packet, &mut said);
        }
        said
    }
}
