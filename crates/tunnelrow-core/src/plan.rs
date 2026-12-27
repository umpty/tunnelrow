//! Which traffic goes where. One table for the router, the routes and the firewall, so that they cannot disagree.

use crate::profile::Offer;
use crate::settings::{Guard, Settings, Target, What};
use crate::text::Name;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Way {
    Through(Name),
    Direct,
    Block,
}

/// What decided about a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    /// The place of a rule in the list, from 1.
    Rule(usize),
    /// A VPN carries this network by itself.
    Own(Name),
    /// A private network that this machine is connected to.
    Local,
    Otherwise,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub network: IpNet,
    pub way: Way,
    pub reason: Reason,
    /// The firewall keeps this traffic from leaving in any other way.
    pub guarded: bool,
}

/// A VPN that counts, in the order in which they were switched on.
#[derive(Debug, Clone)]
pub struct Active<'a> {
    pub name: &'a Name,
    pub offer: &'a Offer,
    /// It does not answer any more.
    pub lost: bool,
    /// False for one that is off and still stops its traffic.
    pub on: bool,
}

/// Networks with what happens to them. The longest network that holds an address counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table(Vec<Entry>);

pub fn all4() -> IpNet {
    IpNet::V4(Ipv4Net::default())
}

pub fn all6() -> IpNet {
    IpNet::V6(Ipv6Net::default())
}

/// Networks that no public address is in.
pub fn private(network: &IpNet) -> bool {
    const PRIVATE: [&str; 9] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    PRIVATE
        .iter()
        .filter_map(|text| text.parse::<IpNet>().ok())
        .any(|private| private.contains(network))
}

/// True when the networks hold at least half of all addresses of a family.
fn most_of(networks: &[IpNet], six: bool) -> bool {
    let mut share = 0.0;
    for network in IpNet::aggregate(&networks.to_vec()) {
        if network.addr().is_ipv6() == six {
            share += 0.5_f64.powi(i32::from(network.prefix_len()));
        }
    }
    // Everything outside 2000::/3 is unused, so that eighth is all of IPv6.
    share >= if six { 0.125 } else { 0.5 }
}

impl Table {
    /// Decides for a whole network, also for the parts that were decided before.
    fn paint(&mut self, entry: Entry) {
        self.0
            .retain(|other| !entry.network.contains(&other.network));
        self.0.push(entry);
    }

    /// Decides for a network, except for the parts that were decided before.
    fn fill(&mut self, entry: Entry) {
        self.0.retain(|other| other.network != entry.network);
        self.0.push(entry);
    }

    fn sort(&mut self) {
        self.0
            .sort_by_key(|entry| (std::cmp::Reverse(entry.network.prefix_len()), entry.network));
    }

    /// The longest networks first.
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    pub fn find(&self, address: IpAddr) -> Option<&Entry> {
        self.0
            .iter()
            .filter(|entry| entry.network.contains(&address))
            .max_by_key(|entry| entry.network.prefix_len())
    }

    /// The entry that decides for the network around this one.
    pub fn around(&self, network: &IpNet) -> Option<&Entry> {
        self.0
            .iter()
            .filter(|entry| entry.network != *network && entry.network.contains(network))
            .max_by_key(|entry| entry.network.prefix_len())
    }

    fn own(&mut self, active: &[Active<'_>], settings: &Settings) {
        let guard = |vpn: &Active<'_>| {
            settings
                .otherwise
                .guard
                .unwrap_or_else(|| settings.guard(vpn.name))
        };
        let counts = |vpn: &&Active<'_>| !(vpn.lost && guard(vpn) == Guard::Never);
        // Of two VPNs with the same network the one that was switched on first keeps it.
        for vpn in active.iter().rev().filter(counts) {
            let way = if vpn.on {
                Way::Through(vpn.name.clone())
            } else {
                Way::Block
            };
            let guarded = guard(vpn) != Guard::Never;
            let mut networks: Vec<IpNet> = vpn.offer.networks.clone();
            let (most4, most6) = (most_of(&networks, false), most_of(&networks, true));
            // A VPN for everything that knows only one family would let the other one out.
            if most4 && !most6 {
                networks.push(all6());
            }
            if most6 && !most4 {
                networks.push(all4());
            }
            for network in networks {
                self.fill(Entry {
                    network,
                    way: way.clone(),
                    reason: Reason::Own(vpn.name.clone()),
                    guarded,
                });
            }
            // Only inside its own networks: a server cannot send the traffic of another VPN into the open.
            let own =
                |network: &&IpNet| vpn.offer.networks.iter().any(|own| own.contains(*network));
            for network in vpn.offer.excluded.iter().filter(own) {
                self.fill(Entry {
                    network: *network,
                    way: Way::Direct,
                    reason: Reason::Own(vpn.name.clone()),
                    guarded: false,
                });
            }
        }
    }

    fn local(&mut self, networks: &[IpNet]) {
        let always = [
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "fe80::/10",
            "ff00::/8",
        ];
        let always = always.iter().filter_map(|text| text.parse().ok());
        // A public network is not believed: a hostile access point could hand out one and see what goes to it.
        for network in networks
            .iter()
            .map(IpNet::trunc)
            .filter(private)
            .chain(always)
        {
            let taken = self.0.iter().any(|entry| {
                private(&entry.network)
                    && entry.network.contains(&network)
                    && matches!(entry.way, Way::Through(_))
            });
            if !taken {
                self.fill(Entry {
                    network,
                    way: Way::Direct,
                    reason: Reason::Local,
                    guarded: false,
                });
            }
        }
    }
}

/// Where a target leads now. `None` when the rule does not count at the moment.
fn resolve(
    target: &Target,
    guard: Option<Guard>,
    settings: &Settings,
    active: &[Active<'_>],
) -> Option<(Way, bool)> {
    let name = match target {
        Target::Direct => return Some((Way::Direct, false)),
        Target::Block => return Some((Way::Block, true)),
        Target::Through(name) => name,
    };
    let guard = guard.unwrap_or_else(|| settings.guard(name));
    match (active.iter().find(|vpn| vpn.on && vpn.name == name), guard) {
        (Some(vpn), Guard::Never) if vpn.lost => None,
        (Some(vpn), _) => Some((Way::Through(vpn.name.clone()), guard != Guard::Never)),
        (None, Guard::Always) => Some((Way::Block, true)),
        (None, _) => None,
    }
}

/// Puts the table together. `local` holds the networks that this machine is connected to.
pub fn plan(settings: &Settings, active: &[Active<'_>], local: &[IpNet]) -> Table {
    let mut table = Table::default();
    let everything = |way: Way, reason: Reason, guarded| {
        [all4(), all6()].map(|network| Entry {
            network,
            way: way.clone(),
            reason: reason.clone(),
            guarded,
        })
    };
    for entry in everything(Way::Direct, Reason::Otherwise, false) {
        table.fill(entry);
    }
    let target = settings.otherwise.target.as_ref();
    let chosen =
        target.and_then(|target| resolve(target, settings.otherwise.guard, settings, active));
    if let Some((way, guarded)) = &chosen {
        for entry in everything(way.clone(), Reason::Otherwise, *guarded) {
            table.fill(entry);
        }
    }
    if target.is_none() {
        table.own(active, settings);
    } else {
        // Small networks of a VPN still go through it: only the rest was decided by hand.
        let small: Vec<(&Active<'_>, Offer)> = active
            .iter()
            .map(|vpn| {
                let networks = vpn.offer.networks.iter().copied().filter(private).collect();
                (
                    vpn,
                    Offer {
                        networks,
                        ..Offer::default()
                    },
                )
            })
            .collect();
        let small: Vec<Active<'_>> = small
            .iter()
            .map(|(vpn, offer)| Active {
                name: vpn.name,
                offer,
                lost: vpn.lost,
                on: vpn.on,
            })
            .collect();
        table.own(&small, settings);
    }
    table.local(local);
    for (at, rule) in settings.rules.iter().enumerate().rev() {
        let Some((way, guarded)) = resolve(&rule.to, rule.guard, settings, active) else {
            continue;
        };
        let What::Networks(networks) = &rule.what;
        for network in networks {
            table.paint(Entry {
                network: *network,
                way: way.clone(),
                reason: Reason::Rule(at + 1),
                guarded,
            });
        }
    }
    table.sort();
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Otherwise, Rule};
    use proptest::prelude::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn offer(networks: &[&str]) -> Offer {
        Offer {
            networks: networks.iter().map(|text| text.parse().unwrap()).collect(),
            ..Offer::default()
        }
    }

    fn rule(network: &str, to: Target, guard: Guard) -> Rule {
        Rule {
            what: What::Networks(vec![network.parse().unwrap()]),
            to,
            guard: Some(guard),
        }
    }

    fn through(text: &str) -> Target {
        Target::Through(name(text))
    }

    fn at(table: &Table, address: &str) -> String {
        let entry = table.find(address.parse().unwrap()).unwrap();
        let way = match &entry.way {
            Way::Through(name) => name.to_string(),
            Way::Direct => "direct".into(),
            Way::Block => "block".into(),
        };
        if entry.guarded {
            format!("{way}!")
        } else {
            way
        }
    }

    struct On(Vec<(Name, Offer, bool)>);

    impl On {
        fn plan(&self, settings: &Settings, local: &[&str]) -> Table {
            let active: Vec<Active<'_>> = self
                .0
                .iter()
                .map(|(name, offer, lost)| Active {
                    name,
                    offer,
                    lost: *lost,
                    on: true,
                })
                .collect();
            let local: Vec<IpNet> = local.iter().map(|text| text.parse().unwrap()).collect();
            plan(settings, &active, &local)
        }
    }

    #[test]
    fn a_vpn_carries_what_it_names() {
        let on = On(vec![
            (name("work"), offer(&["10.9.0.0/16"]), false),
            (name("all"), offer(&["0.0.0.0/0"]), false),
        ]);
        let table = on.plan(&Settings::default(), &["192.168.1.7/24"]);
        assert_eq!(at(&table, "10.9.3.4"), "work!");
        assert_eq!(at(&table, "1.1.1.1"), "all!");
        assert_eq!(
            at(&table, "2001:db8::1"),
            "all!",
            "IPv6 leaks past a VPN that has none"
        );
        assert_eq!(at(&table, "192.168.1.1"), "direct");
        assert_eq!(at(&table, "224.0.0.251"), "direct");
        assert_eq!(at(&table, "192.168.2.1"), "all!");
    }

    #[test]
    fn a_split_everything_is_everything() {
        for networks in [
            &["0.0.0.0/1", "128.0.0.0/1"][..],
            &["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2"][..],
        ] {
            let on = On(vec![(name("all"), offer(networks), false)]);
            assert_eq!(
                at(&on.plan(&Settings::default(), &[]), "2001:db8::1"),
                "all!"
            );
        }
        let on = On(vec![(name("work"), offer(&["10.0.0.0/8"]), false)]);
        assert_eq!(
            at(&on.plan(&Settings::default(), &[]), "2001:db8::1"),
            "direct"
        );
    }

    #[test]
    fn a_network_that_we_are_in_does_not_take_what_a_vpn_names() {
        let on = On(vec![
            (name("work"), offer(&["10.9.0.0/16"]), false),
            (name("all"), offer(&["0.0.0.0/0"]), false),
        ]);
        let table = on.plan(&Settings::default(), &["10.9.1.0/24", "8.8.0.0/16"]);
        assert_eq!(at(&table, "10.9.1.5"), "work!");
        assert_eq!(
            at(&table, "8.8.8.8"),
            "all!",
            "a public network of an access point is believed"
        );
    }

    #[test]
    fn a_vpn_leaves_out_only_parts_of_its_own_networks() {
        let excluding = Offer {
            excluded: ["10.9.5.0/24", "1.0.0.0/8"]
                .map(|text| text.parse().unwrap())
                .to_vec(),
            ..offer(&["10.9.0.0/16"])
        };
        let on = On(vec![
            (name("work"), excluding, false),
            (name("all"), offer(&["0.0.0.0/0"]), false),
        ]);
        let table = on.plan(&Settings::default(), &[]);
        assert_eq!(at(&table, "10.9.1.1"), "work!");
        assert_eq!(at(&table, "10.9.5.1"), "direct");
        assert_eq!(at(&table, "1.1.1.1"), "all!");
    }

    #[test]
    fn the_first_vpn_keeps_a_network_that_two_name() {
        let on = On(vec![
            (name("a"), offer(&["0.0.0.0/0"]), false),
            (name("b"), offer(&["0.0.0.0/0", "10.0.0.0/8"]), false),
        ]);
        let table = on.plan(&Settings::default(), &[]);
        assert_eq!(
            (at(&table, "1.1.1.1"), at(&table, "10.1.1.1")),
            ("a!".into(), "b!".into())
        );
    }

    #[test]
    fn the_first_rule_that_fits_counts() {
        let on = On(vec![(name("all"), offer(&["0.0.0.0/0"]), false)]);
        let settings = Settings {
            rules: vec![
                rule("1.1.1.0/24", Target::Direct, Guard::WhileOn),
                rule("1.1.0.0/16", Target::Block, Guard::WhileOn),
                rule("1.1.1.1/32", through("all"), Guard::WhileOn),
            ],
            ..Settings::default()
        };
        let table = on.plan(&settings, &[]);
        assert_eq!(
            at(&table, "1.1.1.1"),
            "direct",
            "a later rule about a smaller network took over"
        );
        assert_eq!(at(&table, "1.1.2.1"), "block!");
        assert_eq!(at(&table, "1.2.0.1"), "all!");
        assert_eq!(
            table.find("1.1.1.1".parse().unwrap()).unwrap().reason,
            Reason::Rule(1)
        );
    }

    #[test]
    fn a_vpn_that_is_gone_stops_its_traffic_unless_it_may_go_directly() {
        for (guard, lost, off) in [
            (Guard::WhileOn, "vpn!", "direct"),
            (Guard::Always, "vpn!", "block!"),
            (Guard::Never, "direct", "direct"),
        ] {
            let rules = Settings {
                rules: vec![rule("1.0.0.0/8", through("vpn"), guard)],
                ..Settings::default()
            };
            let rest = Settings {
                otherwise: Otherwise {
                    target: Some(through("vpn")),
                    guard: Some(guard),
                },
                ..Settings::default()
            };
            for settings in [rules, rest] {
                let gone = On(vec![(name("vpn"), offer(&[]), true)]).plan(&settings, &[]);
                assert_eq!(at(&gone, "1.1.1.1"), lost, "{guard:?} lost");
                assert_eq!(
                    at(&On(Vec::new()).plan(&settings, &[]), "1.1.1.1"),
                    off,
                    "{guard:?} off"
                );
            }
        }
    }

    #[test]
    fn a_choice_for_the_rest_leaves_the_networks_of_a_company_alone() {
        let on = On(vec![
            (name("work"), offer(&["10.9.0.0/16", "0.0.0.0/0"]), false),
            (name("other"), offer(&["0.0.0.0/0"]), false),
        ]);
        let settings = Settings {
            otherwise: Otherwise {
                target: Some(through("other")),
                guard: None,
            },
            ..Settings::default()
        };
        let table = on.plan(&settings, &[]);
        assert_eq!(
            (
                at(&table, "10.9.0.1"),
                at(&table, "1.1.1.1"),
                at(&table, "2001:db8::1")
            ),
            ("work!".into(), "other!".into(), "other!".into())
        );
    }

    #[test]
    fn a_vpn_says_itself_what_happens_without_it() {
        let work = name("work");
        let own = offer(&["10.9.0.0/16"]);
        for (guard, on, lost, wanted) in [
            (Guard::WhileOn, true, true, "work!"),
            (Guard::Never, true, true, "direct"),
            (Guard::Never, true, false, "work"),
            (Guard::Always, false, false, "block!"),
        ] {
            let settings = Settings {
                guards: [(work.clone(), guard)].into(),
                ..Settings::default()
            };
            let table = plan(
                &settings,
                &[Active {
                    name: &work,
                    offer: &own,
                    lost,
                    on,
                }],
                &[],
            );
            assert_eq!(at(&table, "10.9.0.1"), wanted, "{guard:?}");
            let rule = rule("1.1.1.1/32", through("work"), Guard::WhileOn);
            let settings = Settings {
                rules: vec![Rule {
                    guard: None,
                    ..rule
                }],
                ..settings
            };
            let table = plan(
                &settings,
                &[Active {
                    name: &work,
                    offer: &own,
                    lost,
                    on,
                }],
                &[],
            );
            assert_eq!(
                at(&table, "1.1.1.1"),
                wanted,
                "a rule through it, {guard:?}"
            );
        }
    }

    proptest! {
        /// The table is made of longest networks. A plain walk through the rules has to say the same.
        #[test]
        fn the_table_says_what_the_rules_say(
            rules in proptest::collection::vec((any::<u32>(), 0_u8..=32, 0_u8..3), 0..12),
            probes in proptest::collection::vec(any::<u32>(), 1..40),
        ) {
            let rules: Vec<Rule> = rules.iter().map(|(bits, length, to)| {
                // Few different bits, so that networks lie in each other.
                let network = Ipv4Net::new((bits & 0xc3c3_c3c3).into(), *length).unwrap().trunc();
                let to = [Target::Direct, Target::Block, through("vpn")][usize::from(*to)].clone();
                Rule { what: What::Networks(vec![network.into()]), to, guard: None }
            }).collect();
            let settings = Settings { rules, ..Settings::default() };
            let table = On(vec![(name("vpn"), offer(&[]), false)]).plan(&settings, &[]);
            for bits in probes {
                let address = IpAddr::V4((bits & 0xc3c3_c3c3).into());
                let first = settings.rules.iter().position(|rule| {
                    let What::Networks(networks) = &rule.what;
                    networks[0].contains(&address)
                });
                let reason = table.find(address).unwrap().reason.clone();
                match first {
                    Some(at) => prop_assert_eq!(reason, Reason::Rule(at + 1)),
                    None => prop_assert!(!matches!(reason, Reason::Rule(_))),
                }
            }
        }
    }
}
