//! PPP, RFC 1661, as the side that proves its password and is given an address.

use crate::password::{self, Answer};
use crate::{Fault, Secret};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tunnelrow_ipsec::suite::random;

pub(crate) const IP: u16 = 0x0021;
const LINK: u16 = 0xc021;
const PAP: u16 = 0xc023;
const CHAP: u16 = 0xc223;
const ADDRESS: u16 = 0x8021;

const REQUEST: u8 = 1;
const ACK: u8 = 2;
const NAK: u8 = 3;
const REJECT: u8 = 4;
const END: u8 = 5;
const ENDED: u8 = 6;
const STRANGE: u8 = 8;
const ECHO: u8 = 9;
const ECHOED: u8 = 10;

const MD5: u8 = 5;
const MICROSOFT: u8 = 0x81;

const WAIT: Duration = Duration::from_secs(2);
const TRIES: u32 = 10;
/// After this many corrections both sides will never agree.
const CORRECTIONS: u32 = 10;
const USUAL: u16 = 1500;
pub(crate) const SMALLEST: u16 = 576;

pub(crate) struct Login {
    pub(crate) user: String,
    pub(crate) password: Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    None,
    Plain,
    Md5,
    Microsoft,
}

/// One of the two agreements: about the link, or about addresses.
struct Talk {
    protocol: u16,
    options: Vec<(u8, Vec<u8>)>,
    id: u8,
    due: Instant,
    tries: u32,
    corrections: u32,
    /// The other side accepted ours, and we accepted theirs.
    ours: bool,
    theirs: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Link,
    Proof,
    Address,
    Open,
}

/// What the server handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) address: Ipv4Addr,
    pub(crate) dns: Vec<Ipv4Addr>,
    /// The largest packet that the server takes.
    pub(crate) most: u16,
}

pub(crate) enum Event {
    Send(Vec<u8>),
    Up(Given),
    /// The server starts over, and what it gave may change.
    Again,
    Packet(Vec<u8>),
    Down(Fault),
}

pub(crate) struct Ppp {
    login: Login,
    stage: Stage,
    link: Talk,
    address: Talk,
    method: Method,
    most: u16,
    magic: [u8; 4],
    proof: Option<Answer>,
    /// The last thing said about the password, until somebody answers.
    said: Option<Vec<u8>>,
    due: Instant,
    tries: u32,
}

fn frame(protocol: u16, body: &[u8]) -> Vec<u8> {
    let [high, low] = protocol.to_be_bytes();
    [&[0xff, 3, high, low], body].concat()
}

fn message(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len() + 4).unwrap_or(u16::MAX);
    let [high, low] = length.to_be_bytes();
    [&[code, id, high, low], body].concat()
}

fn options(mut data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut found = Vec::new();
    while let [kind, length, ..] = data {
        found.push((*kind, data.get(2..usize::from(*length))?));
        data = &data[usize::from(*length)..];
    }
    data.is_empty().then_some(found)
}

fn write_options<'a>(options: impl IntoIterator<Item = (u8, &'a [u8])>) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.extend([kind, u8::try_from(value.len() + 2).unwrap_or(u8::MAX)]);
        out.extend(value);
    }
    out
}

impl Talk {
    fn new(protocol: u16, options: Vec<(u8, Vec<u8>)>, now: Instant) -> Self {
        Self {
            protocol,
            options,
            id: 0,
            due: now,
            tries: 0,
            corrections: 0,
            ours: false,
            theirs: false,
        }
    }

    fn done(&self) -> bool {
        self.ours && self.theirs
    }

    fn ask(&mut self, now: Instant, events: &mut Vec<Event>) {
        self.id = self.id.wrapping_add(1);
        self.repeat(now, events);
    }

    fn repeat(&mut self, now: Instant, events: &mut Vec<Event>) {
        self.tries += 1;
        self.due = now + WAIT;
        let options = self.options.iter().map(|(kind, value)| (*kind, &value[..]));
        let body = message(REQUEST, self.id, &write_options(options));
        events.push(Event::Send(frame(self.protocol, &body)));
    }

    /// False when nobody answers.
    fn tick(&mut self, now: Instant, events: &mut Vec<Event>) -> bool {
        if self.ours || now < self.due {
            return true;
        }
        if self.tries == TRIES {
            return false;
        }
        self.repeat(now, events);
        true
    }

    /// Takes an answer to our wishes. False when both sides will never agree.
    fn answered(
        &mut self,
        code: u8,
        id: u8,
        body: &[u8],
        now: Instant,
        events: &mut Vec<Event>,
    ) -> bool {
        if id != self.id || self.ours {
            return true;
        }
        let Some(said) = options(body) else {
            return true;
        };
        match code {
            ACK => self.ours = true,
            NAK => {
                for (kind, value) in said {
                    let wish = self.options.iter_mut().find(|(other, _)| *other == kind);
                    if let Some((_, ours)) = wish.filter(|(_, ours)| ours.len() == value.len()) {
                        *ours = value.to_vec();
                    }
                }
            }
            _ => self
                .options
                .retain(|(kind, _)| !said.iter().any(|(other, _)| other == kind)),
        }
        if !self.ours {
            self.corrections += 1;
            self.tries = 0;
            self.ask(now, events);
        }
        self.corrections < CORRECTIONS
    }
}

fn link(most: u16, magic: [u8; 4], now: Instant) -> Talk {
    let wishes = vec![(1, most.to_be_bytes().to_vec()), (5, magic.to_vec())];
    Talk::new(LINK, wishes, now)
}

fn addresses(now: Instant) -> Talk {
    let nothing = || vec![0; 4];
    Talk::new(
        ADDRESS,
        vec![(3, nothing()), (129, nothing()), (131, nothing())],
        now,
    )
}

impl Ppp {
    /// `most` is the largest packet that fits on the way here.
    pub(crate) fn new(login: Login, most: u16, now: Instant, events: &mut Vec<Event>) -> Self {
        let magic = *random::<4>();
        let mut ppp = Self {
            login,
            stage: Stage::Link,
            link: link(most, magic, now),
            address: addresses(now),
            method: Method::None,
            most: USUAL,
            magic,
            proof: None,
            said: None,
            due: now,
            tries: 0,
        };
        ppp.link.ask(now, events);
        ppp
    }

    pub(crate) fn packet(&self, packet: &[u8]) -> Option<Vec<u8>> {
        (self.stage == Stage::Open).then(|| frame(IP, packet))
    }

    pub(crate) fn take(&mut self, data: &[u8], now: Instant, events: &mut Vec<Event>) {
        let data = data.strip_prefix(&[0xff, 3]).unwrap_or(data);
        let (protocol, body) = match data {
            // An odd first byte is a protocol in short.
            [short, rest @ ..] if short & 1 == 1 => (u16::from(*short), rest),
            [high, low, rest @ ..] => (u16::from_be_bytes([*high, *low]), rest),
            _ => return,
        };
        if protocol == IP {
            if self.stage == Stage::Open {
                events.push(Event::Packet(body.to_vec()));
            }
            return;
        }
        let [code, id, high, low, rest @ ..] = body else {
            return;
        };
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let Some(rest) = length.checked_sub(4).and_then(|length| rest.get(..length)) else {
            return;
        };
        match protocol {
            LINK => self.link(*code, *id, rest, now, events),
            PAP | CHAP if self.stage == Stage::Link => {}
            PAP => self.plain(*code, *id, now, events),
            CHAP => self.challenged(*code, *id, rest, now, events),
            ADDRESS if matches!(self.stage, Stage::Address | Stage::Open) => {
                self.address(*code, *id, rest, now, events);
            }
            ADDRESS => {}
            _ if self.stage == Stage::Link => {}
            _ => {
                self.link.id = self.link.id.wrapping_add(1);
                let mut said = protocol.to_be_bytes().to_vec();
                said.extend(&body[..body.len().min(usize::from(SMALLEST))]);
                let body = message(STRANGE, self.link.id, &said);
                events.push(Event::Send(frame(LINK, &body)));
            }
        }
        self.proceed(now, events);
    }

    /// Goes to the next stage when this one is done.
    fn proceed(&mut self, now: Instant, events: &mut Vec<Event>) {
        if self.stage == Stage::Link && self.link.done() {
            self.stage = Stage::Proof;
            self.tries = 0;
            self.due = now;
            match self.method {
                Method::None => self.said_yes(now, events),
                Method::Plain => {
                    let short = |bytes: &[u8]| {
                        let length = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
                        [&[length], &bytes[..usize::from(length)]].concat()
                    };
                    let user = short(self.login.user.as_bytes());
                    let body = Secret::new([user, short(&self.login.password)].concat());
                    self.said = Some(frame(PAP, &message(REQUEST, 1, &body)));
                    self.repeat(now, events);
                }
                // The server speaks first.
                Method::Md5 | Method::Microsoft => self.due = now + WAIT * TRIES,
            }
        }
        if self.stage == Stage::Address && self.address.done() {
            self.stage = Stage::Open;
            self.opened(events);
        }
    }

    fn repeat(&mut self, now: Instant, events: &mut Vec<Event>) {
        self.tries += 1;
        self.due = now + WAIT;
        if let Some(said) = &self.said {
            events.push(Event::Send(said.clone()));
        }
    }

    fn said_yes(&mut self, now: Instant, events: &mut Vec<Event>) {
        if self.stage == Stage::Proof {
            self.said = None;
            self.stage = Stage::Address;
            self.address = addresses(now);
            self.address.ask(now, events);
        }
    }

    fn opened(&mut self, events: &mut Vec<Event>) {
        let get = |kind| {
            let found = self
                .address
                .options
                .iter()
                .find(|(other, _)| *other == kind);
            let octets: [u8; 4] = found?.1.as_slice().try_into().ok()?;
            Some(Ipv4Addr::from(octets)).filter(|address| {
                !address.is_unspecified()
                    && !address.is_loopback()
                    && !address.is_multicast()
                    && !address.is_broadcast()
            })
        };
        let mut dns: Vec<Ipv4Addr> = [129, 131].into_iter().filter_map(get).collect();
        dns.dedup();
        events.push(match get(3) {
            Some(address) => Event::Up(Given {
                address,
                dns,
                most: self.most,
            }),
            None => Event::Down(Fault::Address),
        });
    }

    fn link(&mut self, code: u8, id: u8, body: &[u8], now: Instant, events: &mut Vec<Event>) {
        match code {
            REQUEST => {
                if self.stage != Stage::Link {
                    if self.stage == Stage::Open {
                        events.push(Event::Again);
                    }
                    self.stage = Stage::Link;
                    let wishes = std::mem::take(&mut self.link.options);
                    let used = self.link.id;
                    self.link = Talk::new(LINK, wishes, now);
                    self.link.id = used;
                    self.link.ask(now, events);
                }
                self.wishes(id, body, events);
            }
            ACK | NAK | REJECT => {
                if !self.link.answered(code, id, body, now, events) {
                    events.push(Event::Down(Fault::Ended));
                }
            }
            END => {
                events.push(Event::Send(frame(LINK, &message(ENDED, id, &[]))));
                let fault = match self.stage {
                    Stage::Proof if self.method != Method::None => Fault::Password,
                    _ => Fault::Ended,
                };
                events.push(Event::Down(fault));
            }
            STRANGE if body.starts_with(&ADDRESS.to_be_bytes()) => {
                events.push(Event::Down(Fault::Address));
            }
            ECHO if self.stage != Stage::Link => {
                let said = body.get(4..).unwrap_or(&[]);
                let said = message(ECHOED, id, &[&self.magic, said].concat());
                events.push(Event::Send(frame(LINK, &said)));
            }
            _ => {}
        }
    }

    /// Answers what the server wants of the link.
    fn wishes(&mut self, id: u8, body: &[u8], events: &mut Vec<Event>) {
        let Some(wishes) = options(body) else {
            return;
        };
        let (mut refused, mut better) = (Vec::new(), Vec::new());
        let (mut method, mut most) = (Method::None, USUAL);
        for (kind, value) in wishes {
            match (kind, value) {
                (1, [high, low]) => {
                    most = u16::from_be_bytes([*high, *low]);
                    if most < SMALLEST {
                        better.push((1, SMALLEST.to_be_bytes().to_vec()));
                    }
                }
                (3, value) => match value {
                    [0xc2, 0x23, MICROSOFT] => method = Method::Microsoft,
                    [0xc2, 0x23, MD5] => method = Method::Md5,
                    // Asking for a better way ends the connection with a server that only knows this one.
                    [0xc0, 0x23] => method = Method::Plain,
                    _ => better.push((3, vec![0xc2, 0x23, MICROSOFT])),
                },
                (2 | 5, [_, _, _, _]) | (7 | 8, []) => {}
                _ => refused.push((kind, value.to_vec())),
            }
        }
        let list = |options: &[(u8, Vec<u8>)]| {
            write_options(options.iter().map(|(kind, value)| (*kind, &value[..])))
        };
        let answer = if !refused.is_empty() {
            message(REJECT, id, &list(&refused))
        } else if !better.is_empty() {
            self.link.corrections += 1;
            if self.link.corrections >= CORRECTIONS {
                events.push(Event::Down(Fault::Method));
                return;
            }
            message(NAK, id, &list(&better))
        } else {
            self.link.theirs = true;
            self.method = method;
            self.most = most;
            message(ACK, id, body)
        };
        events.push(Event::Send(frame(LINK, &answer)));
    }

    fn plain(&mut self, code: u8, id: u8, now: Instant, events: &mut Vec<Event>) {
        if self.method == Method::Plain && self.stage == Stage::Proof && id == 1 {
            match code {
                ACK => self.said_yes(now, events),
                NAK => events.push(Event::Down(Fault::Password)),
                _ => {}
            }
        }
    }

    fn challenged(&mut self, code: u8, id: u8, body: &[u8], now: Instant, events: &mut Vec<Event>) {
        if !matches!(self.method, Method::Md5 | Method::Microsoft) {
            return;
        }
        match code {
            REQUEST => {
                let Some(challenge) = body.split_first().and_then(|(length, rest)| {
                    rest.get(..usize::from(*length))
                        .filter(|rest| !rest.is_empty())
                }) else {
                    return;
                };
                let value = if self.method == Method::Md5 {
                    password::chap(id, &self.login.password, challenge)
                } else {
                    let Ok(password) = std::str::from_utf8(&self.login.password) else {
                        return events.push(Event::Down(Fault::Password));
                    };
                    if challenge.len() != 16 {
                        return;
                    }
                    let answer = password::microsoft(&self.login.user, password, challenge);
                    let value = answer.value.clone();
                    self.proof = Some(answer);
                    value
                };
                let length = u8::try_from(value.len()).unwrap_or(u8::MAX);
                let body = [&[length], &value[..], self.login.user.as_bytes()].concat();
                let said = frame(CHAP, &message(ACK, id, &body));
                self.said = Some(said.clone());
                events.push(Event::Send(said));
            }
            // The codes are those of a request and its answers, moved by one.
            NAK if self.method == Method::Microsoft => {
                let proven = self
                    .proof
                    .take()
                    .is_some_and(|proof| password::proven(body, &proof.expected));
                if proven {
                    self.said_yes(now, events);
                } else if self.stage == Stage::Proof {
                    events.push(Event::Down(Fault::Impostor));
                }
            }
            NAK if self.said.is_some() => self.said_yes(now, events),
            REJECT => {
                let code = String::from_utf8_lossy(body)
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("E=")?.parse::<u16>().ok());
                events.push(Event::Down(match code {
                    Some(648) => Fault::Expired,
                    Some(646 | 647 | 649) => Fault::Forbidden,
                    _ => Fault::Password,
                }));
            }
            _ => {}
        }
    }

    fn address(&mut self, code: u8, id: u8, body: &[u8], now: Instant, events: &mut Vec<Event>) {
        match code {
            REQUEST => {
                if self.stage == Stage::Open {
                    events.push(Event::Again);
                    self.stage = Stage::Address;
                    let used = self.address.id;
                    self.address = addresses(now);
                    self.address.id = used;
                    self.address.ask(now, events);
                }
                let Some(wishes) = options(body) else {
                    return;
                };
                let refused: Vec<(u8, &[u8])> = wishes
                    .into_iter()
                    .filter(|(kind, value)| *kind != 3 || value.len() != 4)
                    .collect();
                let answer = if refused.is_empty() {
                    self.address.theirs = true;
                    message(ACK, id, body)
                } else {
                    message(REJECT, id, &write_options(refused))
                };
                events.push(Event::Send(frame(ADDRESS, &answer)));
            }
            ACK | NAK | REJECT => {
                if !self.address.answered(code, id, body, now, events) {
                    events.push(Event::Down(Fault::Address));
                }
            }
            END => {
                events.push(Event::Send(frame(ADDRESS, &message(ENDED, id, &[]))));
                events.push(Event::Down(Fault::Ended));
            }
            _ => {}
        }
    }

    pub(crate) fn tick(&mut self, now: Instant, events: &mut Vec<Event>) {
        let alive = match self.stage {
            Stage::Link => self.link.tick(now, events),
            Stage::Proof if now < self.due => true,
            Stage::Proof if self.said.is_some() && self.tries < TRIES => {
                self.repeat(now, events);
                true
            }
            Stage::Proof => false,
            Stage::Address => self.address.tick(now, events),
            Stage::Open => true,
        };
        if !alive {
            events.push(Event::Down(Fault::Silent));
        }
    }
}
