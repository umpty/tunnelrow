//! What the program says: a line with a word, and a value in which everything that is not plain is written as %xx.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr};
use tunnelrow_core::profile::{MOST_ADDRESSES, MOST_NETWORKS, Names, Offer};
use tunnelrow_core::text::Domain;
use zeroize::Zeroizing;

const LARGEST_MTU: u32 = 9000;

pub(crate) fn line(word: &str, value: &str) -> Zeroizing<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    // Room from the start, so that no half copy of a secret stays behind when it grows.
    let mut line = Zeroizing::new(Vec::with_capacity(word.len() + 3 * value.len() + 2));
    line.extend(word.bytes());
    line.push(b' ');
    for byte in value.bytes() {
        if byte.is_ascii_graphic() && byte != b'%' {
            line.push(byte);
        } else {
            line.extend([
                b'%',
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]);
        }
    }
    line.push(b'\n');
    line
}

pub(crate) fn split(line: &[u8]) -> Option<(String, String)> {
    let line = std::str::from_utf8(line).ok()?;
    let (word, value) = line.split_once(' ').unwrap_or((line, ""));
    let mut plain = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
            let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
            plain.push(u8::try_from(high << 4 | low).ok()?);
        } else {
            plain.push(byte);
        }
    }
    Some((
        word.to_owned(),
        String::from_utf8_lossy(&plain).into_owned(),
    ))
}

/// What the server hands out, as it comes in.
#[derive(Clone, Default)]
pub(crate) struct Offered {
    offer: Offer,
    /// How many things were left out, because they cannot be or are not known here.
    pub(crate) left_out: usize,
}

fn network(text: &str) -> Option<IpNet> {
    if let Ok(network) = text.parse::<IpNet>() {
        return Some(network.trunc());
    }
    let (address, mask) = text.split_once('/')?;
    let (address, mask): (Ipv4Addr, Ipv4Addr) = (address.parse().ok()?, mask.parse().ok()?);
    Some(
        IpNet::with_netmask(address.into(), mask.into())
            .ok()?
            .trunc(),
    )
}

impl Offered {
    /// False for a word that does not belong to an offer.
    pub(crate) fn take(&mut self, word: &str, value: &str) -> bool {
        let offer = &mut self.offer;
        let fits = match word {
            "address" => {
                let text = value.split('/').next().unwrap_or_default();
                push(&mut offer.addresses, text.parse().ok(), MOST_ADDRESSES)
            }
            "network" => push(&mut offer.networks, network(value), MOST_NETWORKS),
            "except" => push(&mut offer.excluded, network(value), MOST_NETWORKS),
            "dns" => push(&mut offer.dns, value.parse().ok(), MOST_ADDRESSES),
            "domains" => {
                for name in value.split([' ', ',']).filter(|name| !name.is_empty()) {
                    let domain = name.parse::<Domain>().ok();
                    let fits = push(&mut offer.domains, domain, MOST_ADDRESSES);
                    self.left_out += usize::from(!fits);
                }
                true
            }
            "names" | "names-dns" => {
                if word == "names" {
                    if offer.names.len() == MOST_ADDRESSES {
                        self.left_out += 1;
                        return true;
                    }
                    offer.names.push(Names::default());
                }
                let Some(names) = offer.names.last_mut() else {
                    self.left_out += 1;
                    return true;
                };
                for text in value.split([' ', ',']).filter(|text| !text.is_empty()) {
                    let fits = if word == "names" {
                        push(&mut names.domains, text.parse().ok(), MOST_ADDRESSES)
                    } else {
                        push(&mut names.dns, text.parse().ok(), MOST_ADDRESSES)
                    };
                    self.left_out += usize::from(!fits);
                }
                true
            }
            "mtu" => {
                let six = offer.addresses.iter().any(IpAddr::is_ipv6);
                let least = if six { 1280 } else { 576 };
                offer.mtu = value
                    .parse::<u32>()
                    .ok()
                    .and_then(|mtu| u16::try_from(mtu.min(LARGEST_MTU)).ok())
                    .filter(|mtu| *mtu >= least);
                offer.mtu.is_some()
            }
            _ => return false,
        };
        self.left_out += usize::from(!fits);
        true
    }

    /// Without a network of its own the server means everything, in the families that it gave an address for.
    pub(crate) fn finish(mut self) -> Offer {
        for (six, all) in [(false, "0.0.0.0/0"), (true, "::/0")] {
            let own = |network: &IpNet| network.addr().is_ipv6() == six;
            if self.offer.address(six).is_some() && !self.offer.networks.iter().any(own) {
                self.offer.networks.extend(all.parse::<IpNet>());
            }
        }
        for list in [&mut self.offer.networks, &mut self.offer.excluded] {
            list.sort_unstable();
            list.dedup();
        }
        self.offer.addresses.dedup();
        let whole = |names: &Names| !names.domains.is_empty() && !names.dns.is_empty();
        self.offer.names.retain(whole);
        self.offer
    }
}

fn push<T>(list: &mut Vec<T>, item: Option<T>, most: usize) -> bool {
    match item {
        Some(item) if list.len() < most => {
            list.push(item);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tunnelrow_core::profile::BadProfile;

    fn offered(words: &[(&str, &str)]) -> (Offer, usize) {
        let mut offered = Offered::default();
        for (word, value) in words {
            assert!(offered.take(word, value), "{word}");
        }
        let left_out = offered.left_out;
        (offered.finish(), left_out)
    }

    #[test]
    fn a_value_comes_back_as_it_was() {
        for value in ["", "plain", "a b%\n\r\0c", "p\u{e4}ss w\u{f6}rd", "%41"] {
            let line = line("password", value);
            assert_eq!(
                line.iter().position(|byte| *byte == b'\n'),
                Some(line.len() - 1)
            );
            let (word, back) = split(&line[..line.len() - 1]).unwrap();
            assert_eq!((word.as_str(), back.as_str()), ("password", value));
        }
        for bad in ["a %4", "a %zz", "a %"] {
            assert!(split(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn an_offer_is_what_the_server_named() {
        let (offer, left_out) = offered(&[
            ("address", "10.9.0.2"),
            ("network", "10.9.0.7/255.255.0.0"),
            ("network", "10.9.0.0/16"),
            ("except", "10.9.5.0/24"),
            ("dns", "10.9.0.53"),
            ("domains", "corp.example lab.example"),
            ("mtu", "1350"),
        ]);
        assert_eq!(offer.networks, ["10.9.0.0/16".parse().unwrap()]);
        assert_eq!(offer.excluded, ["10.9.5.0/24".parse().unwrap()]);
        assert_eq!(
            (offer.domains.len(), offer.mtu, left_out),
            (2, Some(1350), 0)
        );
        assert!(offer.check().is_ok());
    }

    #[test]
    fn a_server_that_names_no_network_means_everything_of_its_family() {
        let (offer, _) = offered(&[("address", "10.9.0.2")]);
        assert_eq!(offer.networks, ["0.0.0.0/0".parse().unwrap()]);
    }

    #[test]
    fn what_cannot_be_is_counted_and_left_out() {
        let (offer, left_out) = offered(&[
            ("address", "10.9.0.2"),
            ("network", "10.0.0.0/255.0.255.0"),
            ("network", "nonsense"),
            ("dns", "one"),
            ("domains", "good.example bad..example"),
            ("names", "a.example,b..example"),
            ("names-dns", "10.9.0.54,nowhere"),
            ("mtu", "9"),
        ]);
        assert_eq!(left_out, 7);
        assert_eq!(
            (offer.names[0].domains.len(), offer.names[0].dns.len()),
            (1, 1)
        );
        assert_eq!(
            (offer.dns.len(), offer.domains.len(), offer.mtu),
            (0, 1, None)
        );
    }

    proptest! {
        #[test]
        fn no_bytes_break_the_reader(line in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Some((word, value)) = split(&line) {
                Offered::default().take(&word, &value);
            }
        }

        #[test]
        fn whatever_a_server_names_the_offer_can_be_used(
            words in proptest::collection::vec(
                (
                    prop::sample::select(vec![
                        "address", "network", "except", "dns", "domains", "names", "names-dns", "mtu",
                    ]),
                    "([0-9a-f.:/, ]{0,40}|[a-z.,]{0,30}|10\\.[0-9]{1,3}\\.0\\.0/[0-9]{1,2}|\\PC{0,20})",
                ),
                0..60,
            ),
        ) {
            let mut offered = Offered::default();
            for (word, value) in &words {
                prop_assert!(offered.take(word, value));
            }
            let offer = offered.finish();
            prop_assert!(offer.networks.len() <= MOST_NETWORKS + 2 && offer.names.len() <= MOST_ADDRESSES);
            // What the service refuses then is only an address or a server that nobody can have.
            let checked = offer.check();
            prop_assert!(matches!(checked, Ok(()) | Err(BadProfile::Address | BadProfile::Excluded | BadProfile::Mtu | BadProfile::NoAddress)), "{checked:?}");
        }

        #[test]
        fn any_text_comes_back(text in "\\PC{0,60}|[\\x00-\\x1f%]{0,20}") {
            let line = line("password", &text);
            let (word, back) = split(&line[..line.len() - 1]).unwrap();
            prop_assert_eq!((word.as_str(), back), ("password", text));
        }
    }
}
