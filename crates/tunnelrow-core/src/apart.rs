//! An adapter that runs in another process, without the rights of the service. What a hostile server says is read
//! there. Here are both ends of what the two processes say to each other, and nothing of it is believed.

use crate::adapter::{Action, Adapter, Health, State};
use crate::kind::{Answer, News};
use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Room for an offer of the largest size, and for what a process starts with.
const LONGEST: usize = 1 << 20;
/// A packet or a datagram with an address in front.
const LONGEST_PACKET: usize = (1 << 16) + 32;
const LONGEST_ABOUT: usize = 256;
/// More is not true of any protocol. What it says takes room away from packets, also from those of a VPN inside it.
const MOST_OVERHEAD: u16 = 300;
const MOST_STEP: u16 = 64;
/// What a message costs besides its bytes, so that many small ones count as well.
const COST: usize = 2048;

/// What the service says to the other process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    Packet(Vec<u8>),
    Far {
        from: SocketAddr,
        data: Vec<u8>,
    },
    Answer(Answer),
    Renew,
    /// Whether nobody else on this machine uses the port that this kind usually has.
    Alone(bool),
    /// The connection to the server is gone. Only for protocols over TCP.
    Broken,
    /// Says everything at once that a goodbye takes.
    Close,
    /// The same, with time for the answers of the server.
    Leave,
}

/// What comes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// It has given up its rights. Before this it gets nothing that is worth stealing.
    Ready,
    Send {
        to: SocketAddr,
        data: Vec<u8>,
    },
    Receive(Vec<u8>),
    Tell(News),
    About(About),
    /// Everything is said after [`Order::Close`].
    Bye,
}

/// How an adapter is, as far as the router has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub state: State,
    /// Seconds since the keys were agreed on.
    pub agreed: Option<u64>,
    pub overhead: u16,
    pub step: u16,
    /// Connected with ciphers that can be broken.
    #[serde(default)]
    pub weak: bool,
    /// Connected with a server that did not prove that it knows the password.
    #[serde(default)]
    pub unproven: bool,
    /// Connected through the port that this kind usually has.
    #[serde(default)]
    pub usual: bool,
}

impl About {
    pub fn of(adapter: &dyn Adapter, now: Instant) -> Self {
        let health = adapter.health(now);
        Self {
            state: health.state,
            agreed: health.agreed.map(|agreed| agreed.as_secs()),
            overhead: adapter.overhead(),
            step: adapter.step(),
            weak: adapter.weak(),
            unproven: adapter.unproven(),
            usual: adapter.is_usual(),
        }
    }

    /// The seconds go on by themselves, so they are no news.
    pub fn is_news(&self, before: &Self) -> bool {
        let renewed = self.agreed.unwrap_or(0) < before.agreed.unwrap_or(0);
        renewed
            || Self {
                agreed: None,
                ..*self
            } != Self {
                agreed: None,
                ..*before
            }
            || self.agreed.is_some() != before.agreed.is_some()
    }
}

fn address(out: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend(ip.octets());
        }
    }
    out.extend(address.port().to_be_bytes());
}

fn cut(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (family, rest) = data.split_first()?;
    let (ip, rest): (IpAddr, _) = match family {
        4 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (Ipv4Addr::from(*ip).into(), rest)
        }
        6 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (Ipv6Addr::from(*ip).into(), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), rest))
}

fn write(out: &mut impl Write, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let length = u32::try_from(length + 1).map_err(|_| ErrorKind::InvalidInput)?;
    let mut message = Zeroizing::new(Vec::with_capacity(length as usize + 4));
    message.extend(length.to_be_bytes());
    message.push(kind);
    for part in parts {
        message.extend(*part);
    }
    out.write_all(&message)
}

fn read(
    from: &mut impl Read,
    longest: impl Fn(u8) -> usize,
) -> io::Result<(u8, Zeroizing<Vec<u8>>)> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > LONGEST {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut kind = [0];
    from.read_exact(&mut kind)?;
    if length > longest(kind[0]) {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut data = Zeroizing::new(vec![0; length - 1]);
    from.read_exact(&mut data)?;
    Ok((kind[0], data))
}

fn json(value: &impl Serialize) -> io::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(value)?))
}

/// Writes something that is not one of the messages below, such as what the other process starts with.
pub fn write_value(out: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    write(out, 0, &[&json(value)?])
}

pub fn read_value<T: for<'a> Deserialize<'a>>(from: &mut impl Read) -> io::Result<T> {
    let (kind, data) = read(from, |_| LONGEST)?;
    if kind != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&data)?)
}

impl Order {
    /// How much room it takes while it waits.
    pub fn cost(&self) -> usize {
        COST + match self {
            Self::Packet(data) | Self::Far { data, .. } => data.len(),
            _ => 0,
        }
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Packet(packet) => write(out, 1, &[packet]),
            Self::Far { from, data } => {
                let mut head = Vec::new();
                address(&mut head, *from);
                write(out, 2, &[&head, data])
            }
            Self::Answer(answer) => write(out, 3, &[&json(answer)?]),
            Self::Renew => write(out, 4, &[]),
            Self::Broken => write(out, 5, &[]),
            Self::Close => write(out, 6, &[]),
            Self::Leave => write(out, 7, &[]),
            Self::Alone(alone) => write(out, 8, &[&[u8::from(*alone)]]),
        }
    }

    pub fn read(from: &mut impl Read) -> io::Result<Self> {
        let (kind, data) = read(from, |_| LONGEST)?;
        Ok(match kind {
            1 => Self::Packet(data.to_vec()),
            2 => {
                let (from, data) = cut(&data).ok_or(ErrorKind::InvalidData)?;
                Self::Far {
                    from,
                    data: data.to_vec(),
                }
            }
            3 => Self::Answer(serde_json::from_slice(&data)?),
            4 => Self::Renew,
            5 => Self::Broken,
            6 => Self::Close,
            7 => Self::Leave,
            8 => Self::Alone(data[..] == [1]),
            _ => return Err(ErrorKind::InvalidData.into()),
        })
    }

    /// Lets an adapter do what is ordered. False when it is over.
    pub fn act(self, adapter: &mut dyn Adapter, now: Instant, actions: &mut Vec<Action>) -> bool {
        match self {
            Self::Packet(packet) => {
                let to = crate::packet::parse(&packet).map(|parsed| parsed.destination);
                if let Some(to) = to {
                    adapter.outbound(&packet, to, now, actions);
                }
            }
            Self::Far { from, data } => adapter.inbound(&data, from, now, actions),
            Self::Answer(answer) => adapter.answer(answer, now, actions),
            Self::Renew => adapter.renew(),
            Self::Alone(alone) => adapter.set_alone(alone),
            Self::Broken => adapter.broken(now, actions),
            Self::Close | Self::Leave => {
                adapter.close(now, actions);
                return false;
            }
        }
        true
    }
}

impl Reply {
    /// How much room it takes while it waits.
    pub fn cost(&self) -> usize {
        COST + match self {
            Self::Send { data, .. } | Self::Receive(data) => data.len(),
            _ => 0,
        }
    }

    /// True for what makes the service look at the whole, and so may not come all the time.
    pub fn is_heavy(&self) -> bool {
        matches!(self, Self::Tell(_) | Self::About(_))
    }

    /// What an action looks like for the service. An adapter in a process of its own has nothing to hand on.
    pub fn from_action(action: Action) -> Option<Self> {
        match action {
            Action::Send { to, data } => Some(Self::Send { to, data }),
            Action::Receive(packet) => Some(Self::Receive(packet)),
            Action::Tell(news) => Some(Self::Tell(news)),
            Action::Hand(_) | Action::Order(_) => None,
        }
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Send { to, data } => {
                let mut head = Vec::new();
                address(&mut head, *to);
                write(out, 1, &[&head, data])
            }
            Self::Receive(packet) => write(out, 2, &[packet]),
            Self::Tell(news) => write(out, 3, &[&json(news)?]),
            Self::About(about) => write(out, 4, &[&json(about)?]),
            Self::Bye => write(out, 5, &[]),
            Self::Ready => write(out, 6, &[]),
        }
    }

    pub fn read(from: &mut impl Read) -> io::Result<Self> {
        let (kind, data) = read(from, |kind| match kind {
            1 | 2 => LONGEST_PACKET,
            3 => LONGEST,
            _ => LONGEST_ABOUT,
        })?;
        Ok(match kind {
            1 => {
                let (to, data) = cut(&data).ok_or(ErrorKind::InvalidData)?;
                Self::Send {
                    to,
                    data: data.to_vec(),
                }
            }
            2 => Self::Receive(data.to_vec()),
            3 => Self::Tell(serde_json::from_slice(&data)?),
            4 => Self::About(serde_json::from_slice(&data)?),
            5 => Self::Bye,
            6 => Self::Ready,
            _ => return Err(ErrorKind::InvalidData.into()),
        })
    }
}

/// The end of such an adapter that hangs on the router.
pub struct Apart {
    servers: Vec<SocketAddr>,
    about: About,
    since: Instant,
}

impl Apart {
    pub fn new(servers: Vec<SocketAddr>, now: Instant) -> Self {
        Self {
            servers,
            about: About {
                state: State::Connecting,
                agreed: None,
                overhead: 0,
                step: 1,
                weak: false,
                unproven: false,
                usual: false,
            },
            since: now,
        }
    }
}

impl Adapter for Apart {
    fn outbound(
        &mut self,
        packet: &[u8],
        _: IpAddr,
        _: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        if matches!(self.about.state, State::Up | State::Lost) {
            actions.push(Action::Order(Order::Packet(packet.to_vec())));
        }
        true
    }

    fn inbound(&mut self, data: &[u8], from: SocketAddr, _: Instant, actions: &mut Vec<Action>) {
        actions.push(Action::Order(Order::Far {
            from,
            data: data.to_vec(),
        }));
    }

    fn tick(&mut self, _: Instant, _: &mut Vec<Action>) {}

    fn renew(&mut self) {}

    fn overhead(&self) -> u16 {
        self.about.overhead
    }

    fn step(&self) -> u16 {
        self.about.step
    }

    fn health(&self, now: Instant) -> Health {
        let agreed = self.about.agreed.map(|agreed| {
            Duration::from_secs(agreed).saturating_add(now.duration_since(self.since))
        });
        Health {
            state: self.about.state,
            agreed,
        }
    }

    fn weak(&self) -> bool {
        self.about.weak
    }

    fn unproven(&self) -> bool {
        self.about.unproven
    }

    fn is_usual(&self) -> bool {
        self.about.usual
    }

    fn servers(&self) -> Vec<SocketAddr> {
        self.servers.clone()
    }

    fn answer(&mut self, answer: Answer, _: Instant, actions: &mut Vec<Action>) {
        actions.push(Action::Order(Order::Answer(answer)));
    }

    fn learn(&mut self, about: About, now: Instant) {
        self.about = About {
            overhead: about.overhead.min(MOST_OVERHEAD),
            step: about.step.clamp(1, MOST_STEP),
            ..about
        };
        self.since = now;
    }

    /// Only to the servers of the profile, whatever the other process wants.
    fn allows(&self, server: SocketAddr) -> bool {
        self.servers.contains(&server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Offer, SecretText};
    use proptest::prelude::*;

    #[test]
    fn both_ends_understand_each_other() {
        let from = "[2001:db8::1]:1194".parse().unwrap();
        let text = SecretText::new("x".to_owned());
        let orders = [
            Order::Packet(vec![1, 2]),
            Order::Far {
                from,
                data: vec![3],
            },
            Order::Answer(Answer::Text { text, keep: true }),
            Order::Renew,
            Order::Alone(true),
            Order::Alone(false),
            Order::Broken,
            Order::Close,
        ];
        let mut wire = Vec::new();
        for order in &orders {
            order.write(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        for order in &orders {
            assert_eq!(
                format!("{order:?}"),
                format!("{:?}", Order::read(&mut wire).unwrap())
            );
        }
        let about = About {
            state: State::Up,
            agreed: Some(3),
            overhead: 41,
            step: 1,
            weak: true,
            unproven: true,
            usual: true,
        };
        let replies = [
            Reply::Ready,
            Reply::Send {
                to: "192.0.2.1:9".parse().unwrap(),
                data: vec![0; 1400],
            },
            Reply::Receive(vec![]),
            Reply::Tell(News::Offer(Offer::default())),
            Reply::About(about),
            Reply::Bye,
        ];
        let mut wire = Vec::new();
        for reply in &replies {
            reply.write(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        for reply in replies {
            assert_eq!(Reply::read(&mut wire).unwrap(), reply);
        }
        assert!(Reply::read(&mut wire).is_err());
    }

    #[test]
    fn a_message_has_a_size_that_fits_what_it_is() {
        for (kind, length) in [(1, LONGEST_PACKET), (2, LONGEST_PACKET), (4, LONGEST_ABOUT)] {
            let mut wire = Vec::new();
            write(&mut wire, kind, &[&vec![0; length + 1]]).unwrap();
            // Refused before the room for it is taken.
            assert_eq!(
                Reply::read(&mut &wire[..5]).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
        assert_eq!(
            Reply::read(&mut &[255; 5][..]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    /// Says what was asked of it.
    #[derive(Default)]
    struct Echo(Vec<&'static str>);

    impl Adapter for Echo {
        fn outbound(
            &mut self,
            packet: &[u8],
            _: IpAddr,
            _: Instant,
            out: &mut Vec<Action>,
        ) -> bool {
            out.push(Action::Receive(packet.to_vec()));
            true
        }
        fn inbound(&mut self, data: &[u8], to: SocketAddr, _: Instant, out: &mut Vec<Action>) {
            let data = data.to_vec();
            out.push(Action::Send { to, data });
        }
        fn tick(&mut self, _: Instant, _: &mut Vec<Action>) {}
        fn renew(&mut self) {
            self.0.push("renew");
        }
        fn overhead(&self) -> u16 {
            7
        }
        fn step(&self) -> u16 {
            4
        }
        fn health(&self, _: Instant) -> Health {
            Health {
                state: State::Up,
                agreed: Some(Duration::from_secs(3)),
            }
        }
        fn servers(&self) -> Vec<SocketAddr> {
            Vec::new()
        }
        fn answer(&mut self, _: Answer, _: Instant, _: &mut Vec<Action>) {
            self.0.push("answer");
        }
        fn broken(&mut self, _: Instant, _: &mut Vec<Action>) {
            self.0.push("broken");
        }
        fn close(&mut self, _: Instant, out: &mut Vec<Action>) {
            out.push(Action::Hand(Vec::new()));
            self.0.push("close");
        }
    }

    #[test]
    fn what_the_router_asks_reaches_the_adapter_in_the_other_process() {
        let now = Instant::now();
        let server: SocketAddr = "203.0.113.1:1194".parse().unwrap();
        let other: SocketAddr = "203.0.113.2:1194".parse().unwrap();
        let mut packet = vec![0; 20];
        (packet[0], packet[3]) = (0x45, 20);
        packet[16..20].copy_from_slice(&[10, 9, 0, 1]);
        let mut near = Apart::new(vec![server], now);
        let mut far = Echo::default();
        let mut asked = Vec::new();
        // Nothing goes over before it is connected.
        near.outbound(&packet, server.ip(), now, &mut asked);
        assert!(asked.is_empty() && near.health(now).state == State::Connecting);
        near.learn(About::of(&far, now), now);
        assert_eq!((near.overhead(), near.step()), (7, 4));
        assert_eq!(near.health(now).agreed, Some(Duration::from_secs(3)));
        near.outbound(&packet, server.ip(), now, &mut asked);
        near.inbound(&[1, 2], server, now, &mut asked);
        near.answer(Answer::Trust {}, now, &mut asked);
        let orders = asked.into_iter().map(|action| match action {
            Action::Order(order) => order,
            other => panic!("{other:?}"),
        });
        let mut done = Vec::new();
        for order in orders.chain([Order::Renew, Order::Broken]) {
            assert!(order.cost() >= COST && order.act(&mut far, now, &mut done));
        }
        assert!(!Order::Close.act(&mut far, now, &mut done));
        assert_eq!(far.0, ["answer", "renew", "broken", "close"]);
        let replies: Vec<Reply> = done.into_iter().filter_map(Reply::from_action).collect();
        let to = server;
        let sent = Reply::Send {
            to,
            data: vec![1, 2],
        };
        assert_eq!(replies, [Reply::Receive(packet), sent]);
        assert!(
            replies
                .iter()
                .all(|reply| !reply.is_heavy() && reply.cost() > COST)
        );
        // Whatever the other process wants, it only talks to the servers of the profile.
        assert!(near.allows(server) && !near.allows(other) && near.servers() == [server]);
    }

    #[test]
    fn seconds_that_pass_are_no_news() {
        let about = |agreed, overhead| About {
            state: State::Up,
            agreed,
            overhead,
            step: 1,
            weak: false,
            unproven: false,
            usual: false,
        };
        let before = about(Some(10), 0);
        for (now, is_news) in [
            (about(Some(11), 0), false),
            (about(Some(1), 0), true),
            (about(None, 0), true),
            (about(Some(10), 9), true),
        ] {
            assert_eq!(now.is_news(&before), is_news, "{now:?}");
        }
        assert!(Reply::About(before).is_heavy() && Reply::Tell(News::Connecting).is_heavy());
    }

    #[test]
    fn numbers_that_cannot_be_do_no_harm() {
        let now = Instant::now();
        let mut apart = Apart::new(Vec::new(), now);
        for (agreed, overhead, step) in [(u64::MAX, u16::MAX, u16::MAX), (0, 0, 0)] {
            let agreed = Some(agreed);
            apart.learn(
                About {
                    state: State::Up,
                    agreed,
                    overhead,
                    step,
                    weak: false,
                    unproven: false,
                    usual: false,
                },
                now,
            );
            assert!(apart.health(now + Duration::from_secs(9)).agreed.is_some());
            assert!(apart.overhead() <= MOST_OVERHEAD && (1..=MOST_STEP).contains(&apart.step()));
        }
    }

    proptest! {
        #[test]
        fn nothing_that_comes_back_breaks_the_service(bytes in proptest::collection::vec(any::<u8>(), 0..200), kind in 0_u8..8) {
            let _ = Reply::read(&mut bytes.as_slice());
            let mut framed = Vec::new();
            write(&mut framed, kind, &[&bytes]).unwrap();
            let _ = Reply::read(&mut framed.as_slice());
        }
    }
}
