//! Changing routes on macOS by its routing socket, in the words of the `route` tool. That tool needs a process for each
//! route, and a server can hand out thousands of them.

use ipnet::IpNet;
use nix::net::if_::if_nametoindex;
use socket2::{Domain, Socket, Type};
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;

const ADD: u8 = 1;
const DELETE: u8 = 2;
const CHANGE: u8 = 3;
const VERSION: u8 = 5;
/// The numbers of `struct rt_msghdr` before and after the metrics, which are all left at zero.
const HEAD: usize = 36;
const METRICS: usize = 56;

const UP: i32 = 0x1;
const GATEWAY: i32 = 0x2;
const HOST: i32 = 0x4;
const STATIC: i32 = 0x800;
const PROTO2: i32 = 0x4000;
const PROTO1: i32 = 0x8000;
const IFSCOPE: i32 = 0x100_0000;

const INET: u8 = 2;
const LINK: u8 = 18;
const INET6: u8 = 30;

fn address(ip: IpAddr) -> Vec<u8> {
    let mut bytes = vec![0; if ip.is_ipv4() { 16 } else { 28 }];
    match ip {
        IpAddr::V4(ip) => {
            bytes[..2].copy_from_slice(&[16, INET]);
            bytes[4..8].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes[..2].copy_from_slice(&[28, INET6]);
            bytes[8..24].copy_from_slice(&ip.octets());
        }
    }
    bytes
}

/// An interface as the way: only its number counts.
fn link(index: u16) -> Vec<u8> {
    let mut bytes = vec![0; 20];
    bytes[..2].copy_from_slice(&[20, LINK]);
    bytes[2..4].copy_from_slice(&index.to_ne_bytes());
    bytes
}

/// The message for the system. `index` finds the number of an interface.
fn message(words: &[&str], index: impl Fn(&str) -> io::Result<u16>) -> io::Result<Vec<u8>> {
    let odd = || io::Error::from(ErrorKind::InvalidInput);
    let mut rest = words.iter().copied();
    let kind = match (rest.next(), rest.next()) {
        (Some("-n"), Some("add")) => ADD,
        (Some("-n"), Some("delete")) => DELETE,
        (Some("-n"), Some("change")) => CHANGE,
        _ => return Err(odd()),
    };
    let (_family, sort) = (rest.next().ok_or_else(odd)?, rest.next());
    let to = rest.next().ok_or_else(odd)?;
    let to: IpNet = to
        .parse()
        .or_else(|_| to.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| odd())?;
    let mut flags = UP | STATIC;
    if sort == Some("-host") {
        flags |= HOST;
    }
    let (mut way, mut scope) = (None, 0);
    while let Some(word) = rest.next() {
        match word {
            "-interface" => way = Some(link(index(rest.next().ok_or_else(odd)?)?)),
            "-ifscope" => {
                scope = index(rest.next().ok_or_else(odd)?)?;
                flags |= IFSCOPE;
            }
            "-proto1" => flags |= PROTO1,
            "-proto2" => flags |= PROTO2,
            gateway => {
                // What stands behind a "%" is the card, which the list of routes shows for addresses of a link.
                let gateway = gateway.split('%').next().unwrap_or(gateway);
                // The list also names a card by its number or its address, and that is no gateway.
                if let Ok(gateway) = gateway.parse() {
                    way = Some(address(gateway));
                    flags |= GATEWAY;
                }
            }
        }
    }
    if way.is_none() && kind != DELETE {
        return Err(odd());
    }
    let mut parts = vec![(1, address(to.addr()))];
    parts.extend(way.map(|way| (2, way)));
    if flags & HOST == 0 {
        parts.push((4, address(to.netmask())));
    }
    let names: i32 = parts.iter().map(|(name, _)| name).sum();
    let length = HEAD + METRICS + parts.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
    let mut bytes = Vec::with_capacity(length);
    bytes.extend(u16::try_from(length).map_err(|_| odd())?.to_ne_bytes());
    bytes.extend([VERSION, kind]);
    bytes.extend(scope.to_ne_bytes());
    bytes.extend([0; 2]);
    bytes.extend(flags.to_ne_bytes());
    bytes.extend(names.to_ne_bytes());
    bytes.resize(HEAD + METRICS, 0);
    for (_, part) in parts {
        bytes.extend(part);
    }
    Ok(bytes)
}

/// Does what the words say. The error is the one of the system, such as `AlreadyExists`.
pub(crate) fn act(words: &[String]) -> io::Result<()> {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let bytes = message(&words, |name| {
        u16::try_from(if_nametoindex(name)?).map_err(io::Error::other)
    })?;
    let socket = Socket::new(Domain::from(libc::PF_ROUTE), Type::RAW, None)?;
    // Nobody reads what the system says to everybody.
    let _ = socket.shutdown(std::net::Shutdown::Read);
    let written = (&socket).write(&bytes)?;
    if written == bytes.len() {
        Ok(())
    } else {
        Err(ErrorKind::WriteZero.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(text: &str) -> io::Result<Vec<u8>> {
        let words: Vec<&str> = text.split(' ').collect();
        message(&words, |name| match name {
            "utun4" => Ok(9),
            "en0" => Ok(4),
            _ => Err(ErrorKind::NotFound.into()),
        })
    }

    #[test]
    fn the_message_has_the_form_that_the_system_knows() {
        let bytes = made("-n add -inet -net 10.9.0.0/16 -interface utun4").unwrap();
        assert_eq!(bytes.len(), 92 + 16 + 20 + 16);
        assert_eq!(bytes[..4], [144, 0, 5, 1]);
        assert_eq!(bytes[8..12], (UP | STATIC).to_ne_bytes());
        assert_eq!(bytes[12..16], 7_i32.to_ne_bytes());
        assert_eq!(bytes[92..100], [16, 2, 0, 0, 10, 9, 0, 0]);
        assert_eq!(bytes[108..112], [20, 18, 9, 0]);
        assert_eq!(bytes[128..136], [16, 2, 0, 0, 255, 255, 0, 0]);
        let bytes = made("-n add -inet -host 203.0.113.1 192.168.1.1 -ifscope en0 -proto1 -proto2")
            .unwrap();
        assert_eq!(bytes.len(), 92 + 16 + 16);
        assert_eq!(bytes[4..6], [4, 0]);
        let flags = UP | GATEWAY | HOST | STATIC | PROTO1 | PROTO2 | IFSCOPE;
        assert_eq!(bytes[8..12], flags.to_ne_bytes());
        let bytes = made("-n delete -inet6 -net 2001:db8::/32 fe80::1%en0").unwrap();
        assert_eq!((bytes[3], bytes.len()), (2, 92 + 28 * 3));
        assert_eq!(
            bytes[92..104],
            [28, 30, 0, 0, 0, 0, 0, 0, 0x20, 1, 0xd, 0xb8]
        );
    }

    #[test]
    fn what_is_no_route_is_refused() {
        for bad in [
            "",
            "-n",
            "-n flush -inet",
            "-n add -inet -net x 1.1.1.1",
            "-n add -inet -net 1.0.0.0/8",
            "-n add -inet -net 1.0.0.0/8 -interface no9",
        ] {
            made(bad).unwrap_err();
        }
    }
}
