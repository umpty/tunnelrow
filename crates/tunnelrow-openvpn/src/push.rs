//! What a server hands out, and the same options in a file. Everything that is not known here is left out.

use crate::data::Cipher;
use crate::import::words;
use ipnet::{IpNet, Ipv4Net};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tunnelrow_core::profile::{Framing, Offer, SecretText};

const MOST: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pushed {
    pub(crate) offer: Offer,
    pub(crate) cipher: Option<String>,
    pub(crate) peer: Option<u32>,
    pub(crate) framing: Option<Framing>,
    pub(crate) ping: Option<Duration>,
    pub(crate) restart: Option<Duration>,
    /// The keys come from TLS itself.
    pub(crate) exported: bool,
    pub(crate) token: Option<SecretText>,
    /// Something that this client cannot do and the server insists on.
    pub(crate) problem: Option<String>,
}

fn network(address: &str, mask: Option<&str>) -> Option<IpNet> {
    let address: Ipv4Addr = address.parse().ok()?;
    let mask = mask.map_or(Some(Ipv4Addr::BROADCAST), |mask| mask.parse().ok())?;
    Some(Ipv4Net::with_netmask(address, mask).ok()?.trunc().into())
}

/// Whether a route says where it leads. A name in it is not looked up.
pub(crate) fn is_route(key: &str, values: &[String]) -> bool {
    let mut pushed = Pushed::default();
    pushed.option(&[&[key.to_owned()], values].concat());
    !(pushed.offer.networks.is_empty() && pushed.offer.excluded.is_empty())
}

impl Pushed {
    /// Takes one option, by its words.
    pub(crate) fn take(&mut self, option: &str) {
        if let Some(words) = words(option) {
            self.option(&words);
        }
    }

    pub(crate) fn option(&mut self, words: &[String]) {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let word = |at: usize| words.get(at).copied().unwrap_or_default();
        let offer = &mut self.offer;
        if offer.networks.len() + offer.excluded.len() + offer.domains.len() + offer.dns.len()
            > MOST
        {
            return;
        }
        // More than a day is as good as never, and larger numbers cannot be reckoned with.
        let time = |at| {
            Some(Duration::from_secs(
                word(at).parse::<u64>().ok()?.min(86_400),
            ))
        };
        match word(0) {
            "ifconfig" => {
                let Ok(own) = word(1).parse::<Ipv4Addr>() else {
                    return;
                };
                offer.addresses.retain(IpAddr::is_ipv6);
                offer.addresses.insert(0, own.into());
                // The second word is a mask, or the address at the other end.
                let near = match word(2).parse::<Ipv4Addr>() {
                    Ok(mask) if mask.octets()[0] == 255 => network(word(1), Some(word(2))),
                    Ok(_) => network(word(2), None),
                    Err(_) => None,
                };
                offer.networks.extend(near);
            }
            "ifconfig-ipv6" => {
                let net: Option<IpNet> = word(1).parse().ok();
                if let Some(net) = net.filter(|net| net.addr().is_ipv6()) {
                    offer.addresses.retain(IpAddr::is_ipv4);
                    offer.addresses.push(net.addr());
                    offer.networks.push(net.trunc());
                }
            }
            "route" => {
                let Some(net) = network(
                    word(1),
                    words.get(2).copied().filter(|mask| *mask != "default"),
                ) else {
                    return;
                };
                if word(3) == "net_gateway" {
                    offer.excluded.push(net);
                } else {
                    offer.networks.push(net);
                }
            }
            "route-ipv6" => {
                let Ok(net) = word(1).parse::<IpNet>() else {
                    return;
                };
                if word(2) == "net_gateway_ipv6" {
                    offer.excluded.push(net.trunc());
                } else {
                    offer.networks.push(net.trunc());
                }
            }
            "redirect-gateway" | "redirect-private" if word(0) == "redirect-gateway" => {
                if !words.contains(&"!ipv4") {
                    offer.networks.extend("0.0.0.0/0".parse::<IpNet>());
                }
                if words.contains(&"ipv6") {
                    offer.networks.extend("::/0".parse::<IpNet>());
                }
            }
            "dhcp-option" => match word(1) {
                "DNS" | "DNS6" => offer.dns.extend(word(2).parse::<IpAddr>()),
                "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX" => {
                    offer
                        .domains
                        .extend(word(2).parse::<tunnelrow_core::text::Domain>());
                }
                _ => {}
            },
            "dns" => self.dns(&words[1..]),
            "tun-mtu" => offer.mtu = word(1).parse().ok(),
            "cipher" => self.cipher = Some(word(1).to_owned()),
            "peer-id" => self.peer = word(1).parse().ok(),
            "ping" => self.ping = time(1),
            "ping-restart" => self.restart = time(1),
            "keepalive" => {
                self.ping = time(1);
                self.restart = time(2);
            }
            "auth-token" => self.token = Some(SecretText::new(word(1).to_owned())),
            "key-derivation" => self.exported |= word(1) == "tls-ekm",
            "protocol-flags" => self.exported |= words.contains(&"tls-ekm"),
            "comp-lzo" => self.framing = Some(Framing::Lzo),
            "compress" => match word(1) {
                "" | "stub" | "lz4" => self.framing = Some(Framing::Stub),
                "stub-v2" | "lz4-v2" => self.framing = Some(Framing::Stub2),
                // Packets that are not compressed look the same in these. Compressed ones are dropped.
                "lzo" => self.framing = Some(Framing::Lzo),
                other => self.problem = Some(format!("the server compresses with {other}")),
            },
            "fragment" => self.problem = Some("the server cuts packets in pieces".to_owned()),
            _ => {}
        }
    }

    /// The newer way to name DNS servers.
    fn dns(&mut self, words: &[&str]) {
        let offer = &mut self.offer;
        match words {
            ["search-domains", names @ ..] => {
                offer
                    .domains
                    .extend(names.iter().flat_map(|name| name.parse()));
            }
            ["server", _, "address", addresses @ ..] => {
                let bare = |text: &&str| {
                    text.parse::<IpAddr>().ok().or_else(|| {
                        let address = text.parse::<std::net::SocketAddr>().ok()?;
                        (address.port() == 53).then_some(address.ip())
                    })
                };
                offer.dns.extend(addresses.iter().filter_map(bare));
            }
            ["server", _, "resolve-domains", names @ ..] => {
                offer
                    .domains
                    .extend(names.iter().flat_map(|name| name.parse()));
            }
            _ => {}
        }
    }

    /// What a file says by itself about the time before the server says anything.
    pub(crate) fn of_file(options: &[String]) -> Offer {
        let mut pushed = Self::default();
        for option in options {
            pushed.take(option);
        }
        pushed.finish();
        pushed.offer
    }

    pub(crate) fn finish(&mut self) {
        let offer = &mut self.offer;
        for list in [&mut offer.networks, &mut offer.excluded] {
            list.sort_unstable();
            list.dedup();
        }
        let mut seen = Vec::new();
        offer.dns.retain(|server| {
            let new = !seen.contains(server);
            seen.push(*server);
            new
        });
        offer.domains.sort_unstable();
        offer.domains.dedup();
        // A server that says nothing about the size means the usual one, which the room decides about.
        offer.mtu = offer.mtu.filter(|mtu| (576..=9000).contains(mtu));
    }

    pub(crate) fn cipher(&self) -> Option<Cipher> {
        self.cipher.as_deref().and_then(Cipher::named)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pushed(text: &str) -> Pushed {
        let mut pushed = Pushed::default();
        text.split(',').for_each(|option| pushed.take(option));
        pushed.finish();
        pushed
    }

    fn texts(networks: &[IpNet]) -> Vec<String> {
        networks.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn reads_what_a_server_says() {
        let got = pushed(
            "redirect-gateway def1 bypass-dhcp,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example,route 10.20.0.0 255.255.0.0,route 192.0.2.1 255.255.255.255 net_gateway,route-ipv6 2000::/3,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,ifconfig-ipv6 fd00::2/64 fd00::1,ifconfig 10.8.0.2 255.255.255.0,peer-id 3,cipher AES-256-GCM,protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1500,auth-token abc",
        );
        assert_eq!(
            texts(&got.offer.networks),
            [
                "0.0.0.0/0",
                "10.8.0.0/24",
                "10.20.0.0/16",
                "2000::/3",
                "fd00::/64"
            ]
        );
        assert_eq!(texts(&got.offer.excluded), ["192.0.2.1/32"]);
        let addresses: Vec<String> = got
            .offer
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(addresses, ["10.8.0.2", "fd00::2"]);
        assert_eq!(
            (got.cipher(), got.peer, got.exported),
            (Some(Cipher::Gcm256), Some(3), true)
        );
        assert_eq!(
            (got.ping, got.restart),
            (Some(Duration::from_secs(10)), Some(Duration::from_secs(60)))
        );
        assert_eq!(
            (got.offer.dns.len(), got.offer.domains.len(), got.offer.mtu),
            (1, 1, Some(1500))
        );
        got.offer.check().unwrap();
    }

    #[test]
    fn reads_an_old_pair_of_addresses_and_new_dns() {
        let got = pushed(
            "ifconfig 10.8.0.6 10.8.0.5,dns server 0 address 10.8.0.1:53 [fd00::1]:853 fd00::2,dns search-domains a.example b.example",
        );
        assert_eq!(texts(&got.offer.networks), ["10.8.0.5/32"]);
        assert_eq!((got.offer.dns.len(), got.offer.domains.len()), (2, 2));
    }

    #[test]
    fn times_have_an_end() {
        let got = pushed("ping 18446744073709551615,ping-restart 99999999999");
        let day = Some(Duration::from_hours(24));
        assert_eq!((got.ping, got.restart), (day, day));
        assert_eq!(pushed("keepalive 18446744073709551616 5").ping, None);
        assert_eq!(
            pushed("keepalive 18446744073709551615 18446744073709551615").restart,
            day
        );
    }

    #[test]
    fn nonsense_changes_nothing() {
        let got = pushed(
            "ifconfig,ifconfig x y,route,route 1.2.3.4 255.0.255.0,route-ipv6 zz,dhcp-option,dhcp-option DNS x,dns,dns server,up /bin/sh,tun-mtu 7,peer-id -1,, ,ping x",
        );
        assert_eq!(got, Pushed::default());
    }
}
