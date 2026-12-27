//! The little of the DNS that is needed: which name a question is about, and the addresses in an answer.

use crate::text::Domain;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEADER: usize = 12;
const MOST_POINTERS: usize = 16;
const MOST_ANSWERS: usize = 64;
const LONGEST_NAME: usize = 253;
pub const A: u16 = 1;
pub const AAAA: u16 = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadAnswer {
    #[error("the answer is not one of the DNS")]
    Broken,
    #[error("the name does not exist")]
    NoName,
    #[error("the DNS server refused")]
    Refused,
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

/// Reads a name and the place after it.
fn name(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut after = None;
    let mut pointers = 0;
    loop {
        let length = usize::from(*message.get(at)?);
        match length {
            0 => return Some((text, after.unwrap_or(at + 1))),
            1..=63 => {
                if !text.is_empty() {
                    text.push('.');
                }
                for byte in message.get(at + 1..at + 1 + length)? {
                    text.push(char::from(byte.to_ascii_lowercase()));
                }
                if text.len() > LONGEST_NAME * 2 {
                    return None;
                }
                at += 1 + length;
            }
            192.. => {
                pointers += 1;
                if pointers > MOST_POINTERS {
                    return None;
                }
                after = after.or(Some(at + 2));
                at = usize::from(be16(message, at)? & 0x3fff);
            }
            _ => return None,
        }
    }
}

/// The name that a message asks about. `None` when it is not one plain question.
pub fn question(message: &[u8]) -> Option<String> {
    if be16(message, 4)? != 1 || message[2] & 0x78 != 0 {
        return None;
    }
    name(message, HEADER).map(|(name, _)| name)
}

/// A question for the addresses of a name.
pub fn ask(id: u16, domain: &Domain, kind: u16) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER + domain.as_str().len() + 6);
    message.extend(id.to_be_bytes());
    message.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in domain.as_str().split('.') {
        message.push(u8::try_from(label.len()).unwrap_or(63));
        message.extend(label.as_bytes());
    }
    message.push(0);
    message.extend(kind.to_be_bytes());
    message.extend([0, 1]);
    message
}

/// The addresses in the answer to a question made with [`ask`]. `None` when it answers another question.
pub fn addresses(
    message: &[u8],
    id: u16,
    domain: &Domain,
    kind: u16,
) -> Option<Result<Vec<IpAddr>, BadAnswer>> {
    if be16(message, 0)? != id || message.get(2)? & 0x80 == 0 || be16(message, 4)? != 1 {
        return None;
    }
    let (asked, mut at) = name(message, HEADER)?;
    if asked != domain.as_str() || be16(message, at)? != kind {
        return None;
    }
    at += 4;
    match message[3] & 15 {
        0 => {}
        3 => return Some(Err(BadAnswer::NoName)),
        _ => return Some(Err(BadAnswer::Refused)),
    }
    Some(records(message, at, kind).ok_or(BadAnswer::Broken))
}

fn records(message: &[u8], mut at: usize, kind: u16) -> Option<Vec<IpAddr>> {
    let mut found = Vec::new();
    for _ in 0..usize::from(be16(message, 6)?).min(MOST_ANSWERS) {
        let (_, after) = name(message, at)?;
        let length = usize::from(be16(message, after + 8)?);
        let data = message.get(after + 10..after + 10 + length)?;
        if be16(message, after)? == kind && be16(message, after + 2)? == 1 {
            if let Ok(bytes) = <[u8; 4]>::try_from(data) {
                found.push(IpAddr::V4(Ipv4Addr::from(bytes)));
            } else if let Ok(bytes) = <[u8; 16]>::try_from(data) {
                found.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
        }
        at = after + 10 + length;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn answer(id: u16, code: u8, records: &[(&[u8], u16, &[u8])]) -> Vec<u8> {
        let mut message = ask(id, &"nl.example.com".parse().unwrap(), A);
        message[2] = 0x81;
        message[3] = 0x80 | code;
        message[7] = u8::try_from(records.len()).unwrap();
        for (name, kind, data) in records {
            message.extend(*name);
            message.extend(kind.to_be_bytes());
            message.extend([0, 1, 0, 0, 0, 60, 0, u8::try_from(data.len()).unwrap()]);
            message.extend(*data);
        }
        message
    }

    fn read(message: &[u8], id: u16) -> Option<Result<Vec<IpAddr>, BadAnswer>> {
        addresses(message, id, &"nl.example.com".parse().unwrap(), A)
    }

    #[test]
    fn reads_addresses_behind_another_name() {
        let message = answer(
            7,
            0,
            &[
                (b"\xc0\x0c", 5, b"\x01x\x00"),
                (b"\x01x\x00", 1, &[192, 0, 2, 9]),
            ],
        );
        assert_eq!(
            read(&message, 7),
            Some(Ok(vec!["192.0.2.9".parse().unwrap()]))
        );
        assert_eq!(question(&message).as_deref(), Some("nl.example.com"));
    }

    #[test]
    fn does_not_take_an_answer_to_something_else() {
        assert_eq!(read(&answer(8, 0, &[]), 7), None);
        assert_eq!(
            read(&ask(7, &"nl.example.com".parse().unwrap(), A), 7),
            None
        );
        let message = answer(7, 0, &[]);
        assert_eq!(
            addresses(&message, 7, &"other.example.com".parse().unwrap(), A),
            None
        );
        assert_eq!(
            addresses(&message, 7, &"nl.example.com".parse().unwrap(), AAAA),
            None
        );
    }

    #[test]
    fn tells_errors_apart() {
        assert_eq!(read(&answer(7, 3, &[]), 7), Some(Err(BadAnswer::NoName)));
        assert_eq!(read(&answer(7, 5, &[]), 7), Some(Err(BadAnswer::Refused)));
        let mut cut = answer(7, 0, &[(b"\xc0\x0c", 1, &[1, 2, 3, 4])]);
        cut.pop();
        assert_eq!(read(&cut, 7), Some(Err(BadAnswer::Broken)));
    }

    #[test]
    fn a_name_that_points_to_itself_ends() {
        let mut message = ask(1, &"a.com".parse().unwrap(), A);
        message[12..14].copy_from_slice(&[0xc0, 0x0c]);
        assert_eq!(question(&message), None);
    }

    proptest! {
        #[test]
        fn no_bytes_break_the_reader(mut bytes in proptest::collection::vec(any::<u8>(), 0..300), head: bool) {
            if head {
                let mut message = answer(7, 0, &[]);
                message[7] = 9;
                message.append(&mut bytes);
                bytes = message;
            }
            let _ = question(&bytes);
            let _ = read(&bytes, 7);
        }
    }
}
