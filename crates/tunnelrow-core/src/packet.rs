//! Reading and rewriting IP packets. Everything here takes bytes from a stranger.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMP6: u8 = 58;
const FRAGMENT6: u8 = 44;
const HEADER4: usize = 20;
const HEADER6: usize = 40;
const UDP_HEADER: usize = 8;
const MOST_EXTENSIONS: usize = 8;
const QUOTED4: usize = 576 - HEADER4 - 8;
const QUOTED6: usize = 1280 - HEADER6 - 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fragment {
    Whole,
    First(u32),
    Later(u32),
}

/// Where the parts of a packet are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    /// Offset of what comes after the IP headers.
    pub transport: usize,
    pub fragment: Fragment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Source,
    Destination,
}

/// What a packet means for a list of flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Two ports. An echo has its identifier as the first and zero as the second.
    Ports(u16, u16),
    EchoRequest(u16),
    EchoReply(u16),
    /// An error about an earlier packet, which starts at this offset.
    About(usize),
    Other,
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Reads a complete packet. `None` for anything that is not exactly one well formed packet.
pub fn parse(packet: &[u8]) -> Option<Parsed> {
    let length = match packet.first()? >> 4 {
        4 => usize::from(be16(packet, 2)?),
        6 => usize::from(be16(packet, 4)?) + HEADER6,
        _ => return None,
    };
    if length != packet.len() {
        return None;
    }
    parse_start(packet)
}

/// Reads the start of a packet that may be cut off, as errors quote it.
fn parse_start(packet: &[u8]) -> Option<Parsed> {
    match packet.first()? >> 4 {
        4 => parse4(packet),
        6 => parse6(packet),
        _ => None,
    }
}

fn parse4(packet: &[u8]) -> Option<Parsed> {
    let transport = usize::from(packet[0] & 15) * 4;
    if transport < HEADER4 || packet.len() < transport {
        return None;
    }
    let flags = be16(packet, 6)?;
    let id = u32::from(be16(packet, 4)?);
    let fragment = match (flags & 0x1fff, flags & 0x2000) {
        (0, 0) => Fragment::Whole,
        (0, _) => Fragment::First(id),
        _ => Fragment::Later(id),
    };
    Some(Parsed {
        source: Ipv4Addr::from(be32(packet, 12)?).into(),
        destination: Ipv4Addr::from(be32(packet, 16)?).into(),
        protocol: packet[9],
        transport,
        fragment,
    })
}

fn address6(packet: &[u8], at: usize) -> Option<IpAddr> {
    let bytes: [u8; 16] = packet.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(bytes).into())
}

fn parse6(packet: &[u8]) -> Option<Parsed> {
    let source = address6(packet, 8)?;
    let destination = address6(packet, 24)?;
    let mut protocol = packet[6];
    let mut transport = HEADER6;
    let mut fragment = Fragment::Whole;
    for _ in 0..MOST_EXTENSIONS {
        match protocol {
            0 | 60 => {
                protocol = *packet.get(transport)?;
                transport += (usize::from(*packet.get(transport + 1)?) + 1) * 8;
            }
            FRAGMENT6 => {
                protocol = *packet.get(transport)?;
                let place = be16(packet, transport + 2)?;
                let id = be32(packet, transport + 4)?;
                fragment = match (place & 0xfff8, place & 1) {
                    (0, 0) => Fragment::Whole,
                    (0, _) => Fragment::First(id),
                    _ => Fragment::Later(id),
                };
                transport += 8;
                if matches!(fragment, Fragment::Later(_)) {
                    break;
                }
            }
            // A routing header names further destinations, which would go around every rule.
            43 => return None,
            _ => {
                return (transport <= packet.len()).then_some(Parsed {
                    source,
                    destination,
                    protocol,
                    transport,
                    fragment,
                });
            }
        }
    }
    (matches!(fragment, Fragment::Later(_)) && transport <= packet.len()).then_some(Parsed {
        source,
        destination,
        protocol,
        transport,
        fragment,
    })
}

/// Where a piece belongs in the whole, and whether more comes after it.
pub fn place(packet: &[u8], parsed: &Parsed) -> Option<(usize, bool)> {
    let field = if parsed.source.is_ipv4() {
        be16(packet, 6)?
    } else {
        be16(packet, parsed.transport.checked_sub(6)?)?
    };
    Some(if parsed.source.is_ipv4() {
        (usize::from(field & 0x1fff) * 8, field & 0x2000 != 0)
    } else {
        (usize::from(field & 0xfff8), field & 1 != 0)
    })
}

/// A whole packet with what came in pieces. `None` when it is too large.
pub fn whole(parsed: &Parsed, body: &[u8]) -> Option<Vec<u8>> {
    let mut packet = header(
        parsed.source,
        parsed.destination,
        parsed.protocol,
        body.len(),
    )?;
    packet.extend(body);
    Some(packet)
}

/// Tells which flow a packet belongs to. `None` when it is too short for its own protocol.
pub fn kind(packet: &[u8], parsed: &Parsed) -> Option<Kind> {
    if matches!(parsed.fragment, Fragment::Later(_)) {
        return Some(Kind::Other);
    }
    let at = parsed.transport;
    let start = packet.get(at..)?;
    Some(match (parsed.protocol, parsed.source.is_ipv4()) {
        (TCP | UDP, _) => Kind::Ports(be16(start, 0)?, be16(start, 2)?),
        (ICMP, true) => match start.first()? {
            8 => Kind::EchoRequest(be16(start, 4)?),
            0 => Kind::EchoReply(be16(start, 4)?),
            3 | 11 | 12 => Kind::About(at + 8),
            _ => Kind::Other,
        },
        (ICMP6, false) => match start.first()? {
            128 => Kind::EchoRequest(be16(start, 4)?),
            129 => Kind::EchoReply(be16(start, 4)?),
            1..=4 => Kind::About(at + 8),
            _ => Kind::Other,
        },
        _ => Kind::Other,
    })
}

/// The packet that an error is about, which is usually cut off.
pub fn quoted(packet: &[u8], at: usize) -> Option<(Parsed, Kind)> {
    let inner = packet.get(at..)?;
    let parsed = parse_start(inner)?;
    let kind = kind(inner, &parsed)?;
    Some((parsed, kind))
}

fn add(mut sum: u32, bytes: &[u8]) -> u32 {
    let (pairs, rest) = bytes.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Corrects a checksum for bytes that were replaced, as RFC 1624 describes.
fn correct(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
    let removed = u32::from(!fold(add(0, old)));
    !fold(add(u32::from(!checksum) + removed, new))
}

fn correct_at(packet: &mut [u8], at: usize, old: &[u8], new: &[u8]) {
    if let Some(checksum) = be16(packet, at) {
        packet[at..at + 2].copy_from_slice(&correct(checksum, old, new).to_be_bytes());
    }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// Replaces an address and corrects every checksum that covers it. The two addresses are of one family.
pub fn readdress(packet: &mut [u8], parsed: &Parsed, end: End, new: IpAddr) {
    let old = match end {
        End::Source => parsed.source,
        End::Destination => parsed.destination,
    };
    if old.is_ipv4() != new.is_ipv4() {
        return;
    }
    let (old, bytes) = (octets(old), octets(new));
    let at = match (end, new.is_ipv4()) {
        (End::Source, true) => 12,
        (End::Destination, true) => 16,
        (End::Source, false) => 8,
        (End::Destination, false) => 24,
    };
    packet[at..at + bytes.len()].copy_from_slice(&bytes);
    if new.is_ipv4() {
        correct_at(packet, 10, &old, &bytes);
    }
    if matches!(parsed.fragment, Fragment::Later(_)) {
        return;
    }
    let checksum = parsed.transport
        + match parsed.protocol {
            TCP => 16,
            UDP => 6,
            ICMP6 => 2,
            _ => return,
        };
    if parsed.protocol == UDP && new.is_ipv4() && be16(packet, checksum) == Some(0) {
        return;
    }
    correct_at(packet, checksum, &old, &bytes);
    if parsed.protocol == UDP && be16(packet, checksum) == Some(0) {
        packet[checksum..checksum + 2].copy_from_slice(&[0xff, 0xff]);
    }
}

/// Replaces the source inside the packet that an error quotes, and the checksum of the error.
pub fn readdress_quoted(
    packet: &mut [u8],
    parsed: &Parsed,
    at: usize,
    inner: &Parsed,
    new: IpAddr,
) {
    readdress(&mut packet[at..], inner, End::Source, new);
    let from = parsed.transport;
    packet[from + 2..from + 4].fill(0);
    let sum = match parsed.protocol {
        ICMP6 => checksum_with_addresses(packet, parsed),
        _ => !fold(add(0, &packet[from..])),
    };
    packet[from + 2..from + 4].copy_from_slice(&sum.to_be_bytes());
}

fn checksum_with_addresses(packet: &[u8], parsed: &Parsed) -> u16 {
    let body = &packet[parsed.transport..];
    let mut sum = add(0, &octets(parsed.source));
    sum = add(sum, &octets(parsed.destination));
    sum += u32::from(parsed.protocol) + u32::try_from(body.len()).unwrap_or(0);
    !fold(add(sum, body))
}

fn header(source: IpAddr, destination: IpAddr, protocol: u8, body: usize) -> Option<Vec<u8>> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let length = u16::try_from(HEADER4 + body).ok()?;
            let mut packet = Vec::with_capacity(usize::from(length));
            packet.extend([0x45, 0]);
            packet.extend(length.to_be_bytes());
            packet.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            let sum = !fold(add(0, &packet));
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            Some(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let length = u16::try_from(body).ok()?;
            let mut packet = Vec::with_capacity(HEADER6 + body);
            packet.extend([0x60, 0, 0, 0]);
            packet.extend(length.to_be_bytes());
            packet.extend([protocol, 64]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            Some(packet)
        }
        _ => None,
    }
}

fn finish(mut packet: Vec<u8>, checksum: usize) -> Option<Vec<u8>> {
    let parsed = parse(&packet)?;
    let sum = match parsed.protocol {
        ICMP => !fold(add(0, &packet[parsed.transport..])),
        _ => checksum_with_addresses(&packet, &parsed),
    };
    let at = parsed.transport + checksum;
    let sum = if sum == 0 { 0xffff } else { sum };
    packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    Some(packet)
}

/// Makes a packet with one datagram. `None` when the families differ or it does not fit.
pub fn datagram(source: SocketAddr, destination: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    let body = UDP_HEADER + data.len();
    let mut packet = header(source.ip(), destination.ip(), UDP, body)?;
    packet.extend(source.port().to_be_bytes());
    packet.extend(destination.port().to_be_bytes());
    packet.extend(u16::try_from(body).ok()?.to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(data);
    finish(packet, 6)
}

/// The data of a packet that holds one whole datagram.
pub fn datagram_data<'a>(packet: &'a [u8], parsed: &Parsed) -> Option<&'a [u8]> {
    if parsed.protocol != UDP || parsed.fragment != Fragment::Whole {
        return None;
    }
    let length = usize::from(be16(packet, parsed.transport + 4)?);
    packet.get(parsed.transport + UDP_HEADER..parsed.transport + length)
}

/// Why a packet does not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A rule or a protection stops it.
    Forbidden,
    /// No VPN here carries this kind of address.
    NoRoute,
    TooBig(u16),
}

/// The answer that tells a program at once that its packet went nowhere.
pub fn refuse(packet: &[u8], parsed: &Parsed, from: IpAddr, why: Refusal) -> Option<Vec<u8>> {
    if !matches!(parsed.fragment, Fragment::Whole | Fragment::First(_)) {
        return None;
    }
    if matches!(kind(packet, parsed)?, Kind::About(_)) {
        return None;
    }
    let (protocol, start, most) = if parsed.source.is_ipv4() {
        let (code, mtu) = match why {
            Refusal::Forbidden => (13, 0),
            Refusal::NoRoute => (0, 0),
            Refusal::TooBig(mtu) => (4, mtu),
        };
        let mtu = mtu.to_be_bytes();
        (ICMP, [3, code, 0, 0, 0, 0, mtu[0], mtu[1]], QUOTED4)
    } else {
        let (kind, code, mtu) = match why {
            Refusal::Forbidden => (1, 1, 0),
            Refusal::NoRoute => (1, 0, 0),
            Refusal::TooBig(mtu) => (2, 0, mtu),
        };
        let mtu = mtu.to_be_bytes();
        (ICMP6, [kind, code, 0, 0, 0, 0, mtu[0], mtu[1]], QUOTED6)
    };
    let quote = &packet[..packet.len().min(most)];
    let mut answer = header(from, parsed.source, protocol, start.len() + quote.len())?;
    answer.extend(start);
    answer.extend(quote);
    finish(answer, 2)
}

/// Computes every checksum of a packet that was put together by hand. For tests.
pub fn seal(packet: &mut [u8]) {
    let Some(parsed) = parse(packet) else {
        return;
    };
    if parsed.source.is_ipv4() {
        packet[10..12].fill(0);
        let sum = !fold(add(0, &packet[..parsed.transport]));
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let at = match parsed.protocol {
        TCP => 16,
        UDP => 6,
        ICMP => 2,
        _ => return,
    } + parsed.transport;
    if packet.len() < at + 2 {
        return;
    }
    packet[at..at + 2].fill(0);
    let sum = match parsed.protocol {
        ICMP => !fold(add(0, &packet[parsed.transport..])),
        _ => checksum_with_addresses(packet, &parsed),
    };
    packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
}

/// Says which card has an address of IPv6. For the network of the tests.
pub fn advertise(address: Ipv6Addr, to: Ipv6Addr, card: [u8; 6]) -> Option<Vec<u8>> {
    let mut packet = header(address.into(), to.into(), ICMP6, 32)?;
    packet[7] = 255;
    packet.extend([136, 0, 0, 0, 0xe0, 0, 0, 0]);
    packet.extend(address.octets());
    packet.extend([2, 1]);
    packet.extend(card);
    finish(packet, 2)
}

/// True when every checksum of a whole packet is right. For tests.
pub fn intact(packet: &[u8]) -> bool {
    let Some(parsed) = parse(packet) else {
        return false;
    };
    let header = !parsed.source.is_ipv4()
        || fold(add(0, &packet[..usize::from(packet[0] & 15) * 4])) == 0xffff;
    let body = match parsed.protocol {
        ICMP => fold(add(0, &packet[parsed.transport..])) == 0xffff,
        UDP if parsed.source.is_ipv4() && be16(packet, parsed.transport + 6) == Some(0) => true,
        TCP | UDP | ICMP6 => checksum_with_addresses(packet, &parsed) == 0,
        _ => true,
    };
    header && body
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn socket(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn sample(six: bool, data: &[u8]) -> Vec<u8> {
        let (a, b) = if six {
            ("[fd00::1]:4000", "[2001:db8::7]:53")
        } else {
            ("10.0.0.1:4000", "192.0.2.7:53")
        };
        datagram(socket(a), socket(b), data).unwrap()
    }

    #[test]
    fn reads_what_it_makes() {
        for six in [false, true] {
            let packet = sample(six, b"hello");
            let parsed = parse(&packet).unwrap();
            assert!(intact(&packet));
            assert_eq!(kind(&packet, &parsed), Some(Kind::Ports(4000, 53)));
            assert_eq!(datagram_data(&packet, &parsed), Some(&b"hello"[..]));
        }
    }

    #[test]
    fn refuses_a_length_that_lies() {
        let mut packet = sample(false, b"hello");
        packet.push(0);
        assert_eq!(parse(&packet), None);
        packet.truncate(packet.len() - 2);
        assert_eq!(parse(&packet), None);
    }

    #[test]
    fn refuses_a_routing_header() {
        let mut packet = sample(true, &[0; 16]);
        packet[6] = 43;
        assert_eq!(parse(&packet), None);
    }

    #[test]
    fn a_datagram_without_a_checksum_stays_without() {
        let mut packet = sample(false, b"x");
        packet[26..28].fill(0);
        let parsed = parse(&packet).unwrap();
        readdress(
            &mut packet,
            &parsed,
            End::Source,
            "10.9.9.9".parse().unwrap(),
        );
        assert_eq!(&packet[26..28], &[0, 0]);
        assert!(intact(&packet));
    }

    #[test]
    fn a_refusal_quotes_the_packet_and_is_intact() {
        for six in [false, true] {
            let packet = sample(six, &[7; 1300]);
            let parsed = parse(&packet).unwrap();
            let from = if six { "fd00::9" } else { "10.0.0.9" }.parse().unwrap();
            for why in [Refusal::Forbidden, Refusal::NoRoute, Refusal::TooBig(1280)] {
                let answer = refuse(&packet, &parsed, from, why).unwrap();
                assert!(intact(&answer), "{why:?}");
                let read = parse(&answer).unwrap();
                assert_eq!(read.destination, parsed.source);
                let Some(Kind::About(at)) = kind(&answer, &read) else {
                    panic!("no error")
                };
                assert_eq!(quoted(&answer, at).unwrap().1, Kind::Ports(4000, 53));
                assert_eq!(refuse(&answer, &read, from, why), None);
            }
        }
    }

    proptest! {
        #[test]
        fn a_new_address_keeps_the_checksums_right(six: bool, data in proptest::collection::vec(any::<u8>(), 0..200), new: u128, far: bool) {
            let mut packet = sample(six, &data);
            let parsed = parse(&packet).unwrap();
            let new = if six { IpAddr::from(new.to_be_bytes()) } else { IpAddr::from(u32::try_from(new >> 96).unwrap().to_be_bytes()) };
            readdress(&mut packet, &parsed, if far { End::Destination } else { End::Source }, new);
            prop_assert!(intact(&packet));
            let read = parse(&packet).unwrap();
            prop_assert_eq!(if far { read.destination } else { read.source }, new);
        }

        #[test]
        fn no_bytes_break_the_reader(mut bytes in proptest::collection::vec(any::<u8>(), 0..200), version in 4_u8..=6) {
            if let Some(first) = bytes.first_mut() {
                *first = version << 4 | (*first & 15);
            }
            if bytes.len() >= 40 {
                let length = u16::try_from(bytes.len()).unwrap();
                let (at, length) = if version == 4 { (2, length) } else { (4, length - 40) };
                bytes[at..at + 2].copy_from_slice(&length.to_be_bytes());
            }
            if let Some(parsed) = parse(&bytes) {
                let kind = kind(&bytes, &parsed);
                if let Some(Kind::About(at)) = kind && let Some((inner, _)) = quoted(&bytes, at) {
                    let mut copy = bytes.clone();
                    readdress_quoted(&mut copy, &parsed, at, &inner, parsed.source);
                }
                let _ = datagram_data(&bytes, &parsed);
                let from = parsed.source;
                let _ = refuse(&bytes, &parsed, from, Refusal::Forbidden);
                let mut copy = bytes.clone();
                readdress(&mut copy, &parsed, End::Destination, parsed.source);
            }
        }
    }
}
