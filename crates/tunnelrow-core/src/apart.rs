//! An adapter that runs in another process, without the rights of the service. What a hostile server says is read
//! there. Here are both ends of what the two processes say to each other, and nothing of it is believed.

use crate::adapter::{Action, Adapter, Health, State};
use crate::kind::{Answer, News};
use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Larger than any packet, with room for an offer of the largest size.
const LONGEST: usize = 1 << 20;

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

fn read(from: &mut impl Read) -> io::Result<(u8, Zeroizing<Vec<u8>>)> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > LONGEST {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut kind = [0];
    from.read_exact(&mut kind)?;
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
    let (kind, data) = read(from)?;
    if kind != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&data)?)
}

impl Order {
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
        }
    }

    pub fn read(from: &mut impl Read) -> io::Result<Self> {
        let (kind, data) = read(from)?;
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
        }
    }

    pub fn read(from: &mut impl Read) -> io::Result<Self> {
        let (kind, data) = read(from)?;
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
        self.about.step.max(1)
    }

    fn health(&self, now: Instant) -> Health {
        let agreed = self
            .about
            .agreed
            .map(|agreed| Duration::from_secs(agreed) + now.duration_since(self.since));
        Health {
            state: self.about.state,
            agreed,
        }
    }

    fn weak(&self) -> bool {
        self.about.weak
    }

    fn servers(&self) -> Vec<SocketAddr> {
        self.servers.clone()
    }

    fn answer(&mut self, answer: Answer, _: Instant, actions: &mut Vec<Action>) {
        actions.push(Action::Order(Order::Answer(answer)));
    }

    fn learn(&mut self, about: About, now: Instant) {
        self.about = about;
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
        };
        let replies = [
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
