//! PPP, RFC 1661, as the side that proves its password and is given an address.

use crate::password::{self, Answer};
use crate::{Fault, Proof, Secret, clean};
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

/// A server often starts its side only after the call stands, so the first message is lost.
const FIRST_WAIT: Duration = Duration::from_millis(400);
const WAIT: Duration = Duration::from_secs(2);
const TRIES: u32 = 12;
/// After this many corrections both sides will never agree.
const CORRECTIONS: u32 = 10;
const USUAL: u16 = 1500;
pub(crate) const SMALLEST: u16 = 576;

pub(crate) struct Login {
    pub(crate) user: String,
    pub(crate) password: Secret,
    pub(crate) proof: Proof,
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
    /// The server proved that it knows the password.
    pub(crate) mutual: bool,
}

pub(crate) enum Event {
    Send(Vec<u8>),
    /// The server proved that it knows the password.
    Proved,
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
    /// The server wants the password in a way that proves nothing, and that is not allowed.
    less: bool,
    /// The server agreed to the end.
    gone: bool,
    most: u16,
    magic: [u8; 4],
    proof: Option<Answer>,
    /// The number of the last question about the password.
    question: Option<u8>,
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
        self.due = now + if self.tries <= 4 { FIRST_WAIT } else { WAIT };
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
            less: false,
            gone: false,
            most: USUAL,
            magic,
            proof: None,
            question: None,
            said: None,
            due: now,
            tries: 0,
        };
        ppp.link.ask(now, events);
        ppp
    }

    pub(crate) fn close(&mut self, events: &mut Vec<Event>) {
        if self.stage != Stage::Link {
            self.link.id = self.link.id.wrapping_add(1);
            let body = message(END, self.link.id, &[]);
            events.push(Event::Send(frame(LINK, &body)));
        }
    }

    pub(crate) fn is_gone(&self) -> bool {
        self.gone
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
                mutual: self.method == Method::Microsoft,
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
                    (self.said, self.proof, self.question) = (None, None, None);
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
                    events.push(Event::Down(Fault::Disagreed));
                }
            }
            END => {
                events.push(Event::Send(frame(LINK, &message(ENDED, id, &[]))));
                let fault = match self.stage {
                    Stage::Proof if self.said.is_some() => Fault::Password,
                    _ if self.less => self.too_little(),
                    _ => Fault::LinkEnded(clean(body)),
                };
                events.push(Event::Down(fault));
            }
            // The answer to our own end.
            ENDED => self.gone = true,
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
        let may = |method| method == Method::Microsoft || self.login.proof == Proof::Any;
        let (mut asked, mut less) = (false, false);
        for (kind, value) in wishes {
            match (kind, value) {
                (1, [high, low]) => {
                    most = u16::from_be_bytes([*high, *low]);
                    if most < SMALLEST {
                        better.push((1, SMALLEST.to_be_bytes().to_vec()));
                    }
                }
                (3, value) => {
                    asked = true;
                    let wanted = match value {
                        [0xc2, 0x23, MICROSOFT] => Some(Method::Microsoft),
                        [0xc2, 0x23, MD5] => Some(Method::Md5),
                        [0xc0, 0x23] => Some(Method::Plain),
                        _ => None,
                    };
                    match wanted {
                        // Asking for a better way ends the connection with a server that only knows this one.
                        Some(wanted) if may(wanted) => method = wanted,
                        _ => {
                            less |= wanted.is_some();
                            better.push((3, vec![0xc2, 0x23, MICROSOFT]));
                        }
                    }
                }
                (2 | 5, [_, _, _, _]) | (7 | 8, []) => {}
                _ => refused.push((kind, value.to_vec())),
            }
        }
        let nobody_asks = !asked && !may(Method::None);
        self.less = less || nobody_asks;
        let list = |options: &[(u8, Vec<u8>)]| {
            write_options(options.iter().map(|(kind, value)| (*kind, &value[..])))
        };
        let answer = if !refused.is_empty() {
            message(REJECT, id, &list(&refused))
        } else if !better.is_empty() {
            self.link.corrections += 1;
            if self.link.corrections >= CORRECTIONS {
                let method = better.iter().any(|(kind, _)| *kind == 3);
                events.push(Event::Down(if self.less {
                    self.too_little()
                } else if method {
                    Fault::Method
                } else {
                    Fault::Disagreed
                }));
                return;
            }
            message(NAK, id, &list(&better))
        } else if nobody_asks {
            // Not even the password is wanted, so this can be anybody who has the shared secret.
            events.push(Event::Down(self.too_little()));
            return;
        } else {
            self.link.theirs = true;
            self.method = method;
            self.most = most;
            message(ACK, id, body)
        };
        events.push(Event::Send(frame(LINK, &answer)));
    }

    /// Why a server that proves nothing is refused.
    fn too_little(&self) -> Fault {
        if self.login.proof == Proof::Again {
            Fault::Unproven
        } else {
            Fault::Plain
        }
    }

    /// The same for when the server hangs up over it in its own way.
    pub(crate) fn hidden_fault(&self) -> Option<Fault> {
        self.less.then(|| self.too_little())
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
                self.question = Some(id);
                events.push(Event::Send(said));
            }
            _ if self.question != Some(id) => {}
            // The codes are those of a request and its answers, moved by one.
            NAK if self.method == Method::Microsoft => {
                match self.proof.take() {
                    Some(proof) if password::proven(body, &proof.expected) => {
                        self.login.proof = Proof::Again;
                        events.push(Event::Proved);
                        self.said_yes(now, events);
                    }
                    // The same answer once more.
                    None => {}
                    _ => events.push(Event::Down(Fault::Impostor)),
                }
            }
            NAK if self.method == Method::Md5 => self.said_yes(now, events),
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
                events.push(Event::Down(Fault::LinkEnded(clean(body))));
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

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: u16 = 1393;

    struct Scene {
        ppp: Ppp,
        now: Instant,
        sent: Vec<Vec<u8>>,
        heard: Vec<Event>,
    }

    impl Scene {
        fn new() -> Self {
            let login = Login {
                user: "eva".to_owned(),
                password: Secret::new(b"pw".to_vec()),
                proof: Proof::Any,
            };
            let (now, mut events) = (Instant::now(), Vec::new());
            let ppp = Ppp::new(login, SMALL, now, &mut events);
            let mut talk = Self {
                ppp,
                now,
                sent: Vec::new(),
                heard: Vec::new(),
            };
            talk.sort(events);
            talk
        }

        fn sort(&mut self, events: Vec<Event>) {
            for event in events {
                match event {
                    Event::Send(data) => self.sent.push(data),
                    other => self.heard.push(other),
                }
            }
        }

        /// Says something as the server and gives what came back, without the headers of PPP.
        fn say(&mut self, protocol: u16, code: u8, id: u8, body: &[u8]) -> Vec<Vec<u8>> {
            self.raw(&frame(protocol, &message(code, id, body)))
        }

        fn raw(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
            let mut events = Vec::new();
            self.sent.clear();
            self.ppp.take(data, self.now, &mut events);
            self.sort(events);
            self.sent.iter().map(|data| data[2..].to_vec()).collect()
        }

        fn wait(&mut self, seconds: u64) {
            for _ in 0..seconds {
                self.now += Duration::from_secs(1);
                let mut events = Vec::new();
                self.ppp.tick(self.now, &mut events);
                self.sort(events);
            }
        }

        fn agree(&mut self, method: &[u8]) {
            let wishes = [&[1, 4, 5, 0x78, 5, 6, 9, 9, 9, 9], method].concat();
            let back = self.say(LINK, REQUEST, 1, &wishes);
            assert_eq!(back[0][2], ACK);
            let id = self.ppp.link.id;
            self.say(LINK, ACK, id, &[]);
        }

        fn addresses(&mut self) {
            let id = self.ppp.address.id;
            let given = [
                3, 6, 10, 20, 12, 5, 129, 6, 10, 20, 12, 53, 131, 6, 0, 0, 0, 0,
            ];
            let back = self.say(ADDRESS, NAK, id, &given);
            assert_eq!(back[0][6..], given);
            self.say(ADDRESS, ACK, id + 1, &given);
            let back = self.say(ADDRESS, REQUEST, 1, &[3, 6, 10, 255, 255, 0]);
            assert_eq!(back[0][2], ACK);
        }

        fn fault(&self) -> Option<&Fault> {
            self.heard.iter().find_map(|event| match event {
                Event::Down(fault) => Some(fault),
                _ => None,
            })
        }
    }

    const PLAIN: &[u8] = &[3, 4, 0xc0, 0x23];
    const HASHED: &[u8] = &[3, 5, 0xc2, 0x23, MD5];
    const BOTH: &[u8] = &[3, 5, 0xc2, 0x23, MICROSOFT];

    #[test]
    fn the_password_goes_out_once_the_link_stands() {
        let mut talk = Scene::new();
        talk.agree(PLAIN);
        assert_eq!(talk.sent[0][4..], *b"\x01\x01\x00\x0b\x03eva\x02pw");
        assert!(talk.ppp.packet(b"x").is_none());
        talk.say(PAP, ACK, 9, &[0]);
        assert_eq!(talk.ppp.stage, Stage::Proof);
        talk.say(PAP, ACK, 1, &[0]);
        talk.addresses();
        let Some(Event::Up(given)) = talk.heard.pop() else {
            panic!("it is up")
        };
        assert_eq!(given.address, Ipv4Addr::new(10, 20, 12, 5));
        assert_eq!(given.dns, [Ipv4Addr::new(10, 20, 12, 53)]);
        assert_eq!(given.most, 1400);
        assert!(!given.mutual);
        assert_eq!(talk.ppp.packet(b"x").unwrap(), [0xff, 3, 0, 0x21, b'x']);
        for packet in [&[0x21, b'y'][..], &[0xff, 3, 0, 0x21, b'y']] {
            talk.raw(packet);
            assert!(matches!(talk.heard.pop(), Some(Event::Packet(data)) if data == b"y"));
        }
        let echoed = talk.say(LINK, ECHO, 7, &[9, 9, 9, 9, 1, 2]);
        assert_eq!(echoed[0][2..4], [ECHOED, 7]);
        assert_eq!(echoed[0][6..10], talk.ppp.magic);
        assert_eq!(echoed[0][10..], [1, 2]);
        let refused = talk.say(0x8057, REQUEST, 1, &[1, 10, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(refused[0][..3], [0xc0, 0x21, STRANGE]);
        assert_eq!(refused[0][6..8], [0x80, 0x57]);
        talk.say(LINK, REQUEST, 2, PLAIN);
        assert!(matches!(talk.heard.pop(), Some(Event::Again)));
        assert!(talk.ppp.packet(b"x").is_none());
    }

    #[test]
    fn nothing_goes_through_before_the_password_is_right() {
        for method in [PLAIN, HASHED, BOTH] {
            let mut talk = Scene::new();
            for agreed in [false, true] {
                if agreed {
                    talk.agree(method);
                }
                talk.raw(&[0x21, b'y']);
                assert!(talk.ppp.packet(b"x").is_none());
                // Addresses are not talked about before that either.
                assert_eq!(talk.say(ADDRESS, REQUEST, 1, &[3, 6, 1, 2, 3, 4]).len(), 0);
                assert!(talk.heard.is_empty());
            }
        }
        // An answer that fits another method opens nothing.
        let mut talk = Scene::new();
        talk.agree(BOTH);
        talk.say(PAP, ACK, 1, &[0]);
        assert_eq!(talk.ppp.stage, Stage::Proof);
        let mut talk = Scene::new();
        talk.agree(HASHED);
        talk.say(CHAP, NAK, 1, b"welcome");
        assert_eq!(talk.ppp.stage, Stage::Proof);
    }

    #[test]
    fn a_wrong_password_ends_it() {
        let mut talk = Scene::new();
        talk.agree(PLAIN);
        talk.say(PAP, NAK, 1, &[0]);
        assert_eq!(talk.fault(), Some(&Fault::Password));
        for (said, fault) in [
            (&b"E=691 R=1 C=00 V=3 M=no"[..], Fault::Password),
            (b"E=648 R=0", Fault::Expired),
            (b"E=649 R=0", Fault::Forbidden),
            (b"no", Fault::Password),
        ] {
            let mut talk = Scene::new();
            talk.agree(BOTH);
            let challenge = [&[16], &[7; 16][..], b"server"].concat();
            assert_eq!(talk.say(CHAP, REQUEST, 1, &challenge).len(), 1);
            talk.say(CHAP, REJECT, 1, said);
            assert_eq!(talk.fault(), Some(&fault));
        }
    }

    #[test]
    fn a_server_that_does_not_know_the_password_gets_nothing() {
        for said in [&b""[..], b"S=0123", &[b'S'; 60]] {
            let mut talk = Scene::new();
            talk.agree(BOTH);
            talk.say(CHAP, REQUEST, 1, &[&[16], &[7; 16][..]].concat());
            talk.say(CHAP, NAK, 1, said);
            assert_eq!(talk.fault(), Some(&Fault::Impostor));
        }
        // An answer to nothing opens nothing.
        let mut talk = Scene::new();
        talk.agree(BOTH);
        talk.say(CHAP, NAK, 1, b"S=");
        assert_eq!((talk.fault(), talk.ppp.stage), (None, Stage::Proof));
    }

    #[test]
    fn a_server_that_proved_itself_cannot_ask_for_less() {
        for (proof, fault) in [(Proof::Again, Fault::Unproven), (Proof::Once, Fault::Plain)] {
            for method in [PLAIN, HASHED, &[]] {
                let mut talk = Scene::new();
                talk.ppp.login.proof = proof;
                let back = talk.say(LINK, REQUEST, 1, method);
                if method.is_empty() {
                    assert_eq!(back.len(), 0);
                } else {
                    // It says what it wants instead, and the server hangs up or goes on asking.
                    assert_eq!((back[0][2], &back[0][6..]), (NAK, BOTH));
                    assert_eq!(talk.ppp.hidden_fault().as_ref(), Some(&fault));
                    talk.say(LINK, END, 2, &[]);
                }
                assert_eq!(talk.fault(), Some(&fault));
                let mut talk = Scene::new();
                talk.ppp.login.proof = proof;
                for id in 0..20 {
                    talk.say(LINK, REQUEST, id, method);
                }
                let id = talk.ppp.link.id;
                assert_eq!(talk.say(LINK, ACK, id, &[]).len(), 0);
                assert_eq!(talk.fault(), Some(&fault));
            }
        }
        let mut talk = Scene::new();
        talk.ppp.login.proof = Proof::Again;
        talk.agree(BOTH);
        let challenge = [&[16], &[7; 16][..]].concat();
        assert_eq!(talk.say(CHAP, REQUEST, 1, &challenge).len(), 1);
        let expected = talk.ppp.proof.as_ref().unwrap().expected.clone();
        let expected = format!("S={expected}");
        talk.say(CHAP, NAK, 1, expected.as_bytes());
        talk.addresses();
        assert!(matches!(talk.heard.last(), Some(Event::Up(given)) if given.mutual));
        // The same answer again is nothing new, and a wrong one to a new challenge is.
        talk.say(CHAP, NAK, 1, expected.as_bytes());
        assert_eq!(talk.fault(), None);
        talk.say(CHAP, REQUEST, 2, &challenge);
        talk.say(CHAP, NAK, 2, b"S=1");
        assert_eq!(talk.fault(), Some(&Fault::Impostor));
    }

    #[test]
    fn a_server_that_proved_itself_cannot_ask_for_less_in_the_same_connection() {
        for method in [PLAIN, HASHED, &[]] {
            let mut talk = Scene::new();
            talk.agree(BOTH);
            talk.say(CHAP, REQUEST, 1, &[&[16], &[7; 16][..]].concat());
            let expected = talk.ppp.proof.as_ref().unwrap().expected.clone();
            talk.say(CHAP, NAK, 1, format!("S={expected}").as_bytes());
            assert!(matches!(talk.heard[..], [Event::Proved]));
            // Before and after there are addresses.
            if method == PLAIN {
                talk.addresses();
            }
            talk.say(LINK, REQUEST, 7, method);
            talk.say(LINK, ACK, talk.ppp.link.id, &[]);
            talk.wait(5);
            let password = |data: &Vec<u8>| data.windows(2).any(|two| two == b"pw");
            assert!(!talk.sent.iter().any(password));
            talk.say(LINK, END, 8, &[]);
            assert_eq!(talk.fault(), Some(&Fault::Unproven));
        }
    }

    #[test]
    fn an_answer_about_the_password_has_the_number_of_the_question() {
        for (method, right) in [(BOTH, false), (HASHED, true)] {
            let mut talk = Scene::new();
            talk.agree(method);
            talk.say(CHAP, REQUEST, 5, &[&[16], &[7; 16][..]].concat());
            for id in [4, 77] {
                talk.say(CHAP, NAK, id, b"S=1");
                talk.say(CHAP, REJECT, id, b"E=691");
            }
            assert_eq!((talk.fault(), talk.ppp.stage), (None, Stage::Proof));
            talk.say(CHAP, NAK, 5, b"S=1");
            assert_eq!(talk.ppp.stage == Stage::Address, right);
        }
    }

    #[test]
    fn an_end_before_the_password_says_nothing_about_it() {
        let mut talk = Scene::new();
        talk.agree(BOTH);
        talk.say(LINK, END, 1, &[]);
        assert_eq!(talk.fault(), Some(&Fault::LinkEnded(String::new())));
        let mut talk = Scene::new();
        talk.agree(BOTH);
        talk.say(CHAP, REQUEST, 1, &[&[16], &[7; 16][..]].concat());
        talk.say(LINK, END, 1, &[]);
        assert_eq!(talk.fault(), Some(&Fault::Password));
    }

    #[test]
    fn a_hash_answers_a_challenge() {
        let mut talk = Scene::new();
        talk.agree(HASHED);
        assert_eq!(talk.say(CHAP, REQUEST, 5, &[9, 1]).len(), 0);
        let back = talk.say(CHAP, REQUEST, 5, &[2, 1, 2, b's']);
        assert_eq!(back[0][6], 16);
        assert_eq!(
            back[0][7..23],
            password::chap(5, &talk.ppp.login.password, &[1, 2])
        );
        assert_eq!(back[0][23..], *b"eva");
        talk.say(CHAP, NAK, 5, b"welcome");
        assert_eq!(talk.ppp.stage, Stage::Address);
    }

    #[test]
    fn what_is_not_known_is_refused_and_what_is_wrong_corrected() {
        let mut talk = Scene::new();
        let back = talk.say(LINK, REQUEST, 1, &[13, 3, 6, 5, 6, 1, 2, 3, 4]);
        assert_eq!(back[0][2..], [REJECT, 1, 0, 7, 13, 3, 6]);
        let back = talk.say(LINK, REQUEST, 2, &[3, 5, 0xc2, 0x23, 0x80]);
        assert_eq!(back[0][2], NAK);
        assert_eq!(back[0][6..], *BOTH);
        let back = talk.say(LINK, REQUEST, 3, &[1, 4, 0, 100]);
        assert_eq!(back[0][6..], [1, 4, 2, 64]);
        for id in 4..20 {
            talk.say(LINK, REQUEST, id, &[3, 4, 0xc2, 0x27]);
        }
        assert_eq!(talk.fault(), Some(&Fault::Method));
        let id = talk.ppp.link.id;
        let back = talk.say(LINK, REJECT, id, &[5, 6, 0, 0, 0, 0]);
        assert_eq!(back[0][6..], [1, 4, 5, 113]);
        assert_eq!(talk.say(LINK, NAK, id, &[1, 4, 1, 1]).len(), 0);
    }

    #[test]
    fn a_silent_or_useless_server_is_given_up() {
        let mut talk = Scene::new();
        talk.wait(60);
        assert_eq!(talk.fault(), Some(&Fault::Silent));
        for method in [PLAIN, BOTH, &[]] {
            let mut talk = Scene::new();
            talk.agree(method);
            talk.wait(60);
            assert_eq!(talk.fault(), Some(&Fault::Silent));
        }
        let mut talk = Scene::new();
        talk.agree(&[]);
        let (id, zero) = (talk.ppp.address.id, [3, 6, 0, 0, 0, 0]);
        talk.say(ADDRESS, REQUEST, 1, &zero);
        talk.say(ADDRESS, ACK, id, &zero);
        assert_eq!(talk.fault(), Some(&Fault::Address));
        for (protocol, code, body, fault) in [
            (LINK, END, &[][..], Fault::LinkEnded(String::new())),
            (LINK, END, b"full", Fault::LinkEnded("full".to_owned())),
            (ADDRESS, END, &[], Fault::LinkEnded(String::new())),
            (LINK, STRANGE, &[0x80, 0x21, 1], Fault::Address),
        ] {
            let mut talk = Scene::new();
            talk.agree(&[]);
            talk.say(protocol, code, 1, body);
            assert_eq!(talk.fault(), Some(&fault));
        }
    }

    #[test]
    fn an_address_that_changes_is_told() {
        let mut talk = Scene::new();
        talk.agree(&[]);
        talk.addresses();
        talk.heard.clear();
        let back = talk.say(ADDRESS, REQUEST, 2, &[2, 6, 0, 45, 15, 1]);
        assert_eq!(back[1][2], REJECT);
        assert!(matches!(talk.heard[..], [Event::Again]));
        talk.addresses();
        assert!(matches!(talk.heard.last(), Some(Event::Up(_))));
    }

    #[test]
    fn lengths_that_lie_are_dropped() {
        let mut talk = Scene::new();
        for bad in [
            &[][..],
            &[0xff],
            &[0xc0, 0x21, 1],
            &[0xc0, 0x21, 1, 1, 0, 3],
            &[0xc0, 0x21, 1, 1, 0, 90, 1],
            &[0xc0, 0x21, 1, 1, 0, 6, 1, 1],
            &[0xc0, 0x21, 1, 1, 0, 6, 1, 0],
            &[0xc0, 0x21, 2, 1, 0, 6, 1, 9],
        ] {
            assert!(talk.raw(bad).is_empty(), "{bad:?}");
        }
        assert!(talk.heard.is_empty());
    }
}
