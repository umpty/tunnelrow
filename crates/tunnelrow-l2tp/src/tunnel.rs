//! L2TP version 2, RFC 2661: one tunnel with one call in it.

use crate::{Fault, clean};
use std::time::{Duration, Instant};
use tunnelrow_ipsec::suite::random;

const CONTROL: u16 = 0x8000;
const LENGTH: u16 = 0x4000;
const NUMBERED: u16 = 0x0800;
const OFFSET: u16 = 0x0200;
const VERSION: u16 = 2;
const MANDATORY: u16 = 0x8000;
const HIDDEN: u16 = 0x4000;

const START: u16 = 1;
const STARTED: u16 = 2;
const CONNECTED: u16 = 3;
const STOP: u16 = 4;
const HELLO: u16 = 6;
const CALL: u16 = 10;
const CALLED: u16 = 11;
const IN_CALL: u16 = 12;
const HANG_UP: u16 = 14;

const RESULT: u16 = 1;
const TUNNEL: u16 = 9;
const CHALLENGE: u16 = 11;
const SESSION: u16 = 14;

const WAIT: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(8);
const TRIES: u32 = 6;
const QUIET: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Starting,
    Calling,
    Open,
}

struct Unheard {
    number: u16,
    data: Vec<u8>,
    due: Instant,
    wait: Duration,
    tries: u32,
}

pub(crate) struct Tunnel {
    stage: Stage,
    ours: (u16, u16),
    theirs: (u16, u16),
    next: u16,
    wanted: u16,
    waiting: Vec<Unheard>,
    /// The server counts packets, so it wants us to do the same.
    counted: Option<u16>,
    heard: Instant,
}

pub(crate) enum Event {
    /// For the server, as the content of a datagram.
    Send(Vec<u8>),
    /// The call stands.
    Open,
    Frame(Vec<u8>),
    Down(Fault),
}

fn half(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn put(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = u16::try_from(value.len() + 6).unwrap_or(u16::MAX);
    out.extend((MANDATORY | length).to_be_bytes());
    out.extend([0, 0]);
    out.extend(kind.to_be_bytes());
    out.extend(value);
}

/// The values in a control message. `None` when it is broken.
fn values(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut found = Vec::new();
    while !data.is_empty() {
        let head = half(data, 0)?;
        let length = usize::from(head & 0x03ff);
        let (vendor, kind) = (half(data, 2)?, half(data, 4)?);
        let value = data.get(6..length)?;
        if vendor == 0 && head & HIDDEN == 0 {
            found.push((kind, value));
        }
        data = &data[length..];
    }
    Some(found)
}

fn get<'a>(values: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    let found = values.iter().find(|(other, _)| *other == kind);
    found.map(|(_, value)| *value)
}

fn identity() -> u16 {
    u16::from_be_bytes(*random::<2>()).max(1)
}

impl Tunnel {
    pub(crate) fn new(now: Instant, events: &mut Vec<Event>) -> Self {
        let mut tunnel = Self {
            stage: Stage::Starting,
            ours: (identity(), identity()),
            theirs: (0, 0),
            next: 0,
            wanted: 0,
            waiting: Vec::new(),
            counted: None,
            heard: now,
        };
        let mut body = Vec::new();
        put(&mut body, 2, &[1, 0]);
        put(&mut body, 3, &3_u32.to_be_bytes());
        put(&mut body, 4, &0_u32.to_be_bytes());
        put(&mut body, 7, b"client");
        put(&mut body, TUNNEL, &tunnel.ours.0.to_be_bytes());
        put(&mut body, 10, &4_u16.to_be_bytes());
        tunnel.say(START, 0, &body, now, events);
        tunnel
    }

    fn say(&mut self, kind: u16, session: u16, body: &[u8], now: Instant, events: &mut Vec<Event>) {
        let mut data = Vec::new();
        data.extend((CONTROL | LENGTH | NUMBERED | VERSION).to_be_bytes());
        data.extend([0, 0]);
        for value in [self.theirs.0, session, self.next, self.wanted] {
            data.extend(value.to_be_bytes());
        }
        if kind != 0 {
            put(&mut data, 0, &kind.to_be_bytes());
            data.extend(body);
        }
        let length = u16::try_from(data.len()).unwrap_or(u16::MAX);
        data[2..4].copy_from_slice(&length.to_be_bytes());
        if kind != 0 {
            self.waiting.push(Unheard {
                number: self.next,
                data: data.clone(),
                due: now + WAIT,
                wait: WAIT,
                tries: 1,
            });
            self.next = self.next.wrapping_add(1);
        }
        events.push(Event::Send(data));
    }

    pub(crate) fn frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if self.stage != Stage::Open {
            return None;
        }
        let flags = if self.counted.is_some() {
            NUMBERED | VERSION
        } else {
            VERSION
        };
        let mut out = Vec::with_capacity(10 + frame.len());
        for value in [flags, self.theirs.0, self.theirs.1] {
            out.extend(value.to_be_bytes());
        }
        if let Some(number) = &mut self.counted {
            out.extend(number.to_be_bytes());
            out.extend([0, 0]);
            *number = number.wrapping_add(1);
        }
        out.extend(frame);
        Some(out)
    }

    pub(crate) fn take(&mut self, data: &[u8], now: Instant, events: &mut Vec<Event>) {
        // Whatever is broken is dropped, as on any network.
        let _ = self.read(data, now, events);
    }

    fn read(&mut self, data: &[u8], now: Instant, events: &mut Vec<Event>) -> Option<()> {
        let flags = half(data, 0)?;
        if flags & 0x000f != VERSION {
            return None;
        }
        let (mut at, mut data) = (2, data);
        if flags & LENGTH != 0 {
            data = data.get(..usize::from(half(data, 2)?))?;
            at += 2;
        }
        let (tunnel, session) = (half(data, at)?, half(data, at + 2)?);
        at += 4;
        let mut numbers = None;
        if flags & NUMBERED != 0 {
            numbers = Some((half(data, at)?, half(data, at + 2)?));
            at += 4;
        }
        if tunnel != self.ours.0 {
            return None;
        }
        if flags & CONTROL != 0 {
            let (number, heard) = numbers?;
            return self.control(number, heard, data.get(at..)?, now, events);
        }
        if flags & OFFSET != 0 {
            at += 2 + usize::from(half(data, at)?);
        }
        if session != self.ours.1 || self.stage != Stage::Open {
            return None;
        }
        if numbers.is_some() {
            self.counted.get_or_insert(0);
        }
        self.heard = now;
        events.push(Event::Frame(data.get(at..)?.to_vec()));
        Some(())
    }

    fn control(
        &mut self,
        number: u16,
        heard: u16,
        body: &[u8],
        now: Instant,
        events: &mut Vec<Event>,
    ) -> Option<()> {
        self.heard = now;
        self.waiting
            .retain(|one| one.number.wrapping_sub(heard) < 0x8000);
        if body.is_empty() {
            return None;
        }
        let ahead = number.wrapping_sub(self.wanted);
        if ahead != 0 {
            if ahead >= 0x8000 {
                self.say(0, 0, &[], now, events);
            }
            return None;
        }
        let values = values(body)?;
        self.wanted = self.wanted.wrapping_add(1);
        let mut said = Vec::new();
        self.obey(&values, now, &mut said);
        // A server that ends it waits for this before it lets go.
        if !said.iter().any(|event| matches!(event, Event::Send(_))) {
            self.say(0, 0, &[], now, events);
        }
        events.extend(said);
        Some(())
    }

    fn obey(&mut self, values: &[(u16, &[u8])], now: Instant, events: &mut Vec<Event>) {
        let kind = get(values, 0).and_then(|value| half(value, 0));
        let number = |kind| get(values, kind).and_then(|value| half(value, 0));
        match (kind, self.stage) {
            (Some(STARTED), Stage::Starting) => {
                if get(values, CHALLENGE).is_some() {
                    events.push(Event::Down(Fault::TunnelPassword));
                    return;
                }
                let Some(theirs) = number(TUNNEL).filter(|theirs| *theirs != 0) else {
                    return;
                };
                self.theirs.0 = theirs;
                self.stage = Stage::Calling;
                self.say(CONNECTED, 0, &[], now, events);
                let mut body = Vec::new();
                put(&mut body, SESSION, &self.ours.1.to_be_bytes());
                put(&mut body, 15, &1_u32.to_be_bytes());
                self.say(CALL, 0, &body, now, events);
            }
            (Some(CALLED), Stage::Calling) => {
                let Some(theirs) = number(SESSION).filter(|theirs| *theirs != 0) else {
                    return;
                };
                self.theirs.1 = theirs;
                self.stage = Stage::Open;
                let mut body = Vec::new();
                put(&mut body, 24, &1_000_000_000_u32.to_be_bytes());
                put(&mut body, 19, &1_u32.to_be_bytes());
                self.say(IN_CALL, theirs, &body, now, events);
                events.push(Event::Open);
            }
            (Some(STOP | HANG_UP), _) => {
                let reason = get(values, RESULT).unwrap_or_default();
                events.push(Event::Down(Fault::HungUp {
                    call: kind == Some(HANG_UP),
                    result: half(reason, 0).unwrap_or(0),
                    error: half(reason, 2).unwrap_or(0),
                    text: clean(reason.get(4..).unwrap_or_default()),
                }));
            }
            _ => {}
        }
    }

    pub(crate) fn tick(&mut self, now: Instant, events: &mut Vec<Event>) {
        for one in &mut self.waiting {
            if now < one.due {
                continue;
            }
            if one.tries == TRIES {
                events.push(Event::Down(Fault::Silent));
                return;
            }
            one.tries += 1;
            one.wait = (one.wait * 2).min(LONGEST);
            one.due = now + one.wait;
            one.data[10..12].copy_from_slice(&self.wanted.to_be_bytes());
            events.push(Event::Send(one.data.clone()));
        }
        if self.stage == Stage::Open
            && self.waiting.is_empty()
            && now.duration_since(self.heard) >= QUIET
        {
            self.probe(now, events);
        }
    }

    /// Asks whether the server is still there.
    pub(crate) fn probe(&mut self, now: Instant, events: &mut Vec<Event>) {
        if self.waiting.is_empty() {
            self.say(HELLO, 0, &[], now, events);
        }
    }

    pub(crate) fn close(&mut self, now: Instant, events: &mut Vec<Event>) {
        if self.stage == Stage::Open {
            let mut body = Vec::new();
            put(&mut body, RESULT, &[0, 3]);
            put(&mut body, SESSION, &self.ours.1.to_be_bytes());
            self.say(HANG_UP, self.theirs.1, &body, now, events);
        }
        let mut body = Vec::new();
        put(&mut body, TUNNEL, &self.ours.0.to_be_bytes());
        put(&mut body, RESULT, &[0, 1]);
        self.say(STOP, 0, &body, now, events);
    }

    /// Says again what nobody confirmed.
    pub(crate) fn insist(&self, events: &mut Vec<Event>) {
        let again = self.waiting.iter().map(|one| Event::Send(one.data.clone()));
        events.extend(again);
    }

    /// True when the server has not said anything so far.
    pub(crate) fn unanswered(&self) -> bool {
        self.stage == Stage::Starting
    }

    /// True when the server confirmed everything that was said.
    pub(crate) fn heard_all(&self) -> bool {
        self.waiting.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hung(call: bool, result: u16, error: u16, text: &str) -> Fault {
        Fault::HungUp {
            call,
            result,
            error,
            text: text.to_owned(),
        }
    }

    /// A control message of a server.
    fn say(tunnel: u16, number: u16, heard: u16, values: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = vec![0xc8, 2, 0, 0];
        for value in [tunnel, 0, number, heard] {
            data.extend(value.to_be_bytes());
        }
        for (kind, value) in values {
            put(&mut data, *kind, value);
        }
        let length = u16::try_from(data.len()).unwrap();
        data[2..4].copy_from_slice(&length.to_be_bytes());
        data
    }

    fn take(tunnel: &mut Tunnel, data: &[u8], now: Instant) -> (usize, Vec<Event>) {
        let mut events = Vec::new();
        tunnel.take(data, now, &mut events);
        let sent = |event: &Event| matches!(event, Event::Send(_));
        let count = events.iter().filter(|event| sent(event)).count();
        events.retain(|event| !sent(event));
        (count, events)
    }

    fn open(now: Instant) -> Tunnel {
        let mut tunnel = Tunnel::new(now, &mut Vec::new());
        let ours = tunnel.ours.0;
        let started = say(ours, 0, 1, &[(0, &[0, 2]), (9, &[0, 7])]);
        // The connection and the call go out together.
        assert_eq!(take(&mut tunnel, &started, now).0, 2);
        let called = say(ours, 1, 3, &[(0, &[0, 11]), (14, &[0, 9])]);
        let (sent, events) = take(&mut tunnel, &called, now);
        assert_eq!(sent, 1);
        assert!(matches!(events[..], [Event::Open]));
        tunnel
    }

    #[test]
    fn a_server_may_refuse_the_tunnel_or_the_call() {
        let now = Instant::now();
        for (values, wanted) in [
            (vec![(0, &[0, 4][..]), (1, &[0, 5])], hung(false, 5, 0, "")),
            (
                vec![(0, &[0, 14][..]), (1, b"\0\x02\0\x04full")],
                hung(true, 2, 4, "full"),
            ),
            (vec![(0, &[0, 4][..])], hung(false, 0, 0, "")),
            (
                vec![(0, &[0, 2][..]), (9, &[0, 7]), (11, &[1, 2, 3])],
                Fault::TunnelPassword,
            ),
        ] {
            let mut tunnel = Tunnel::new(now, &mut Vec::new());
            let data = say(tunnel.ours.0, 0, 1, &values);
            let (sent, events) = take(&mut tunnel, &data, now);
            assert_eq!(sent, 1, "it is confirmed");
            assert!(matches!(&events[..], [Event::Down(fault)] if *fault == wanted));
        }
        let mut tunnel = open(now);
        let data = say(tunnel.ours.0, 2, 4, &[(0, &[0, 14]), (1, &[0, 3])]);
        let (_, events) = take(&mut tunnel, &data, now);
        assert!(matches!(events[..], [Event::Down(Fault::HungUp { .. })]));
    }

    #[test]
    fn data_comes_in_every_shape() {
        let now = Instant::now();
        let mut tunnel = open(now);
        let ([a, b], [c, d]) = (tunnel.ours.0.to_be_bytes(), tunnel.ours.1.to_be_bytes());
        assert_eq!(tunnel.frame(b"x").unwrap(), [0, 2, 0, 7, 0, 9, b'x']);
        for data in [
            &[0, 2, a, b, c, d, b'y'][..],
            &[0x40, 2, 0, 9, a, b, c, d, b'y', 0, 0],
            &[2, 2, a, b, c, d, 0, 1, 0, b'y'],
        ] {
            let (_, events) = take(&mut tunnel, data, now);
            assert!(matches!(&events[..], [Event::Frame(frame)] if frame == b"y"));
        }
        assert_eq!(tunnel.frame(b"x").unwrap().len(), 7);
        let numbered = [8, 2, a, b, c, d, 0, 0, 0, 0, b'y'];
        assert_eq!(take(&mut tunnel, &numbered, now).1.len(), 1);
        // A server that counts wants to be answered in kind.
        for number in 0..2 {
            let sent = tunnel.frame(b"x").unwrap();
            assert_eq!(sent[..], [8, 2, 0, 7, 0, 9, 0, number, 0, 0, b'x']);
        }
        for bad in [
            &[][..],
            &[0, 3, a, b, c, d, b'y'],
            &[0, 2, a, b, c, d ^ 1, b'y'],
            &[0, 2, a ^ 1, b, c, d, b'y'],
            &[0x40, 2, 0, 99, a, b, c, d, b'y'],
            &[2, 2, a, b, c, d, 0, 99, b'y'],
            &[0xc8, 2, 0, 12, a, b],
        ] {
            let (sent, events) = take(&mut tunnel, bad, now);
            assert_eq!((sent, events.len()), (0, 0), "{bad:?}");
        }
    }

    #[test]
    fn a_control_message_counts_once_and_in_its_turn() {
        let now = Instant::now();
        let mut tunnel = open(now);
        let ours = tunnel.ours.0;
        let stop: &[(u16, &[u8])] = &[(0, &[0, 4]), (1, &[0, 1])];
        // For another tunnel, ahead of its turn, and from before.
        for data in [
            say(ours ^ 1, 2, 4, stop),
            say(ours, 3, 4, stop),
            say(ours, 1, 4, stop),
        ] {
            assert_eq!(take(&mut tunnel, &data, now).1.len(), 0);
        }
        let mut hidden = say(ours, 2, 4, stop);
        hidden[12] |= 0x40;
        let mut other = Tunnel::new(now, &mut Vec::new());
        assert_eq!(take(&mut other, &hidden, now).1.len(), 0);
        let (_, events) = take(&mut tunnel, &say(ours, 2, 4, stop), now);
        assert!(matches!(events[..], [Event::Down(Fault::HungUp { .. })]));
    }

    #[test]
    fn a_silent_server_is_asked_and_then_given_up() {
        let now = Instant::now();
        let mut tunnel = open(now);
        let heard = say(tunnel.ours.0, 2, 4, &[]);
        take(&mut tunnel, &heard, now);
        assert!(tunnel.heard_all());
        let (mut asked, mut down) = (0, false);
        for second in 0..120 {
            let mut events = Vec::new();
            tunnel.tick(now + Duration::from_secs(second), &mut events);
            asked += usize::from(matches!(events.first(), Some(Event::Send(_))));
            down |= matches!(events.first(), Some(Event::Down(Fault::Silent)));
        }
        assert_eq!(asked, usize::try_from(TRIES).unwrap());
        assert!(down);
        // An old message is confirmed again and does nothing.
        let old = say(tunnel.ours.0, 0, 1, &[(0, &[0, 2]), (9, &[0, 7])]);
        let (sent, events) = take(&mut tunnel, &old, now);
        assert_eq!((sent, events.len()), (1, 0));
    }
}
