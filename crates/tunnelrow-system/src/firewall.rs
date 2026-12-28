//! The second guard. It holds when the router is gone: what belongs in a VPN does not leave in another way.
//!
//! Both texts are made from the same table as the routes, the longest networks first.

use crate::arrange::{Arrangement, Questions};
use crate::link::Link;
use std::fmt::Write;
use tunnelrow_core::kind::Protocol;
use tunnelrow_core::plan::{Entry, Way};

/// The mark on our own packets on Linux.
pub const MARK: u32 = 0x7472;
pub const TABLE: &str = "tunnelrow";
/// The group of the service on macOS, which has no marks. Other programs of root are not in it, so the ways out that
/// are made for the service are not theirs.
pub const GROUP: u32 = 5290;

fn stops(entry: &Entry) -> bool {
    entry.guarded && entry.way != Way::Direct
}

/// True when there is anything to stop.
pub fn needed(arrangement: &Arrangement) -> bool {
    arrangement.table.entries().iter().any(stops) || takes_all_questions(arrangement)
}

fn takes_all_questions(arrangement: &Arrangement) -> bool {
    arrangement
        .dns
        .as_ref()
        .is_some_and(|dns| dns.questions == Questions::All)
}

/// Entries after the last one that stops anything add nothing.
fn entries(arrangement: &Arrangement) -> &[Entry] {
    let entries = arrangement.table.entries();
    let last = entries.iter().rposition(stops).map_or(0, |at| at + 1);
    &entries[..last]
}

/// The rules for the packet filter of macOS, for an anchor of our own.
pub fn pf(arrangement: &Arrangement, interface: &str, link: &Link) -> String {
    let mut text = String::new();
    let mut add = |rule: std::fmt::Arguments<'_>| {
        let _ = writeln!(text, "{rule}");
    };
    add(format_args!("pass quick on lo0 all no state"));
    add(format_args!("pass quick on {interface} all no state"));
    for other in link.others.iter().filter(|other| *other != interface) {
        add(format_args!("pass quick on {other} all no state"));
    }
    for server in &arrangement.servers {
        let (address, port) = (server.address.ip(), server.address.port());
        let family = if address.is_ipv6() { "inet6" } else { "inet" };
        // A program that speaks a protocol for us runs as this user, and nobody else may use the hole.
        let user = if arrangement.adopted.contains(server) {
            "nobody".to_owned()
        } else {
            format!("root group {GROUP}")
        };
        let protocol = match server.protocol {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
            Protocol::Esp => {
                add(format_args!(
                    "pass out quick {family} proto esp from any to {address} no state"
                ));
                continue;
            }
        };
        add(format_args!(
            "pass out quick {family} proto {protocol} from any to {address} port {port} user {user} no state"
        ));
    }
    add(format_args!(
        "pass out quick inet proto udp from any port 68 to any port 67 no state"
    ));
    add(format_args!(
        "pass out quick inet6 proto udp from any port 546 to any port 547 no state"
    ));
    for kind in ["routersol", "neighbrsol", "neighbradv"] {
        add(format_args!(
            "pass out quick inet6 proto icmp6 all icmp6-type {kind} no state"
        ));
    }
    if takes_all_questions(arrangement) {
        add(format_args!(
            "block return out quick proto {{ tcp, udp }} from any to any port {{ 53, 853 }}"
        ));
    }
    for entry in entries(arrangement) {
        let family = if entry.network.addr().is_ipv6() {
            "inet6"
        } else {
            "inet"
        };
        let network = entry.network;
        if stops(entry) {
            add(format_args!(
                "block return out quick {family} from any to {network}"
            ));
        } else {
            add(format_args!(
                "pass out quick {family} from any to {network} no state"
            ));
        }
    }
    text
}

/// A complete table for nftables, which replaces the one before in one step.
pub fn nft(arrangement: &Arrangement, interface: &str) -> String {
    let mut text = format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n chain guard {{\n"
    );
    let mut add = |rule: std::fmt::Arguments<'_>| {
        let _ = writeln!(text, "  {rule}");
    };
    add(format_args!("oifname {{ \"lo\", \"{interface}\" }} accept"));
    add(format_args!(
        "meta oifkind {{ \"tun\", \"wireguard\" }} accept"
    ));
    for server in &arrangement.servers {
        let (address, port) = (server.address.ip(), server.address.port());
        let family = if address.is_ipv6() { "ip6" } else { "ip" };
        // The mark alone is not enough: small tools that everybody may start can set one.
        match server.protocol {
            Protocol::Udp => add(format_args!(
                "meta skuid 0 meta mark {MARK} {family} daddr {address} udp dport {port} accept"
            )),
            Protocol::Tcp => add(format_args!(
                "meta skuid 0 meta mark {MARK} {family} daddr {address} tcp dport {port} accept"
            )),
            Protocol::Esp => add(format_args!(
                "meta skuid 0 {family} daddr {address} meta l4proto esp accept"
            )),
        }
    }
    add(format_args!("udp sport 68 udp dport 67 accept"));
    add(format_args!("udp sport 546 udp dport 547 accept"));
    add(format_args!("icmpv6 type {{ 133, 135, 136 }} accept"));
    if takes_all_questions(arrangement) {
        add(format_args!(
            "meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} reject with icmpx admin-prohibited"
        ));
    }
    for entry in entries(arrangement) {
        let family = if entry.network.addr().is_ipv6() {
            "ip6"
        } else {
            "ip"
        };
        let network = entry.network;
        if stops(entry) {
            add(format_args!(
                "{family} daddr {network} reject with icmpx admin-prohibited"
            ));
        } else {
            add(format_args!("{family} daddr {network} accept"));
        }
    }
    text.push_str(" }\n");
    for hook in ["output", "forward"] {
        let _ = writeln!(
            text,
            " chain {hook} {{ type filter hook {hook} priority 0; policy accept; jump guard; }}"
        );
    }
    text.push_str("}\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arrange::Dns;
    use tunnelrow_core::kind::Server;
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::Offer;
    use tunnelrow_core::settings::{Guard, Settings};

    fn server(address: &str, protocol: Protocol) -> Server {
        let address = address.parse().unwrap();
        Server { address, protocol }
    }

    fn arrangement(guard: Guard) -> Arrangement {
        let offer = Offer {
            networks: vec!["0.0.0.0/0".parse().unwrap()],
            ..Offer::default()
        };
        let name = "vpn".parse().unwrap();
        let mut settings = Settings::default();
        settings.otherwise.guard = Some(guard);
        Arrangement {
            table: plan(
                &settings,
                &[Active {
                    name: &name,
                    offer: &offer,
                    lost: false,
                    on: true,
                }],
                &["192.168.1.0/24".parse().unwrap()],
            ),
            servers: vec![server("203.0.113.1:51820", Protocol::Udp)],
            adopted: Vec::new(),
            mtu: 1420,
            dns: None,
        }
    }

    #[test]
    fn stops_everything_but_the_way_to_the_server_and_the_local_network() {
        let text = pf(&arrangement(Guard::WhileOn), "utun9", &Link::default());
        let at = |rule: &str| {
            text.find(rule)
                .unwrap_or_else(|| panic!("{rule} is not in\n{text}"))
        };
        assert!(
            at("to 203.0.113.1 port 51820 user root group 5290")
                < at("block return out quick inet from any to 0.0.0.0/0")
        );
        assert!(
            at("pass out quick inet from any to 192.168.1.0/24")
                < at("block return out quick inet from any to 0.0.0.0/0")
        );
        at("block return out quick inet6 from any to ::/0");
        let text = nft(&arrangement(Guard::WhileOn), "tunnelrow0");
        assert!(
            text.contains("ip6 daddr ::/0 reject")
                && text.contains(
                    "meta skuid 0 meta mark 29810 ip daddr 203.0.113.1 udp dport 51820 accept"
                )
        );
    }

    #[test]
    fn each_server_is_open_for_its_own_protocol() {
        let handed = server("203.0.113.2:443", Protocol::Tcp);
        let servers = vec![
            server("203.0.113.1:443", Protocol::Tcp),
            handed,
            server("203.0.113.3:0", Protocol::Esp),
        ];
        let arrangement = Arrangement {
            servers,
            adopted: vec![handed],
            ..arrangement(Guard::WhileOn)
        };
        let text = pf(&arrangement, "utun9", &Link::default());
        for line in [
            "proto tcp from any to 203.0.113.1 port 443 user root group 5290 no state",
            "proto tcp from any to 203.0.113.2 port 443 user nobody no state",
            "proto esp from any to 203.0.113.3 no state",
        ] {
            assert!(
                text.contains(&format!("pass out quick inet {line}\n")),
                "{line}"
            );
        }
        let text = nft(&arrangement, "tunnelrow0");
        for line in [
            "meta skuid 0 meta mark 29810 ip daddr 203.0.113.2 tcp dport 443 accept",
            "meta skuid 0 ip daddr 203.0.113.3 meta l4proto esp accept",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }

    #[test]
    fn a_vpn_that_may_be_passed_by_has_no_firewall() {
        assert!(needed(&arrangement(Guard::WhileOn)));
        assert!(!needed(&arrangement(Guard::Never)));
        assert!(!needed(&Arrangement::default()));
    }

    #[test]
    fn what_is_sent_on_is_held_like_what_is_made_here() {
        let text = nft(&arrangement(Guard::WhileOn), "tunnelrow0");
        for hook in ["output", "forward"] {
            let chain = format!(
                "chain {hook} {{ type filter hook {hook} priority 0; policy accept; jump guard; }}"
            );
            assert!(text.contains(&chain));
        }
    }

    #[test]
    fn questions_for_the_dns_stay_inside() {
        let dns = Some(Dns {
            servers: Vec::new(),
            questions: Questions::All,
        });
        let text = pf(
            &Arrangement {
                dns,
                ..arrangement(Guard::WhileOn)
            },
            "utun9",
            &Link::default(),
        );
        let block = text.find("port { 53, 853 }").unwrap();
        assert!(
            block < text.find("to 192.168.1.0/24").unwrap(),
            "the router of the house may still be asked"
        );
    }
}
