//! Which traffic goes where. One table for the router, the routes and the firewall, so that they cannot disagree.

use crate::profile::Offer;
use crate::settings::{Guard, Otherwise, Settings, Target, What};
use crate::text::Name;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
    /// The router of this network, which has to stay out of a VPN.
    Router,
    /// The server of this VPN, which runs through another one.
    Server(Name),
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
pub struct Table {
    /// The longest first.
    entries: Vec<Entry>,
    places: BTreeMap<IpNet, usize>,
    /// Which lengths there are, the longest first.
    lengths: Vec<u8>,
}

/// A table while it is made.
#[derive(Default)]
struct Draft {
    entries: BTreeMap<IpNet, Entry>,
    /// Networks that one VPN leaves out and that go to another one, which only carries them as part of something
    /// larger. A network that this machine is in still counts more than that.
    parts: BTreeSet<IpNet>,
}

/// What a VPN says about networks: true for one that it carries, false for one that it leaves out.
struct Says<'a> {
    vpn: &'a Active<'a>,
    networks: BTreeMap<IpNet, bool>,
    lengths: Vec<u8>,
}

impl<'a> Says<'a> {
    fn new(vpn: &'a Active<'a>) -> Self {
        let mut own = vpn.offer.networks.clone();
        let (most4, most6) = (most_of(&own, false), most_of(&own, true));
        // A VPN for everything that knows only one family would let the other one out.
        if most4 && !most6 {
            own.push(all6());
        }
        if most6 && !most4 {
            own.push(all4());
        }
        let mut networks: BTreeMap<IpNet, bool> =
            own.into_iter().map(|network| (network, true)).collect();
        for network in &vpn.offer.excluded {
            networks.insert(*network, false);
        }
        let mut lengths: Vec<u8> = networks.keys().map(IpNet::prefix_len).collect();
        lengths.sort_unstable_by(|one, other| other.cmp(one));
        lengths.dedup();
        Self {
            vpn,
            networks,
            lengths,
        }
    }

    /// True when it carries what is around a network that it leaves out.
    fn leaves_out(&self, network: &IpNet) -> bool {
        upwards(*network)
            .skip(1)
            .any(|around| self.networks.get(&around) == Some(&true))
    }

    /// The network with which it carries this one. `None` when it does not, or leaves it out.
    fn carries(&self, network: &IpNet) -> Option<IpNet> {
        let around = |length: &u8| Some(IpNet::new(network.addr(), *length).ok()?.trunc());
        let (found, carried) = self
            .lengths
            .iter()
            .filter(|length| **length <= network.prefix_len())
            .filter_map(around)
            .find_map(|around| Some((around, *self.networks.get(&around)?)))?;
        carried.then_some(found)
    }
}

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
pub fn most_of(networks: &[IpNet], six: bool) -> bool {
    let mut share = 0.0;
    for network in IpNet::aggregate(&networks.to_vec()) {
        if network.addr().is_ipv6() == six {
            share += 0.5_f64.powi(i32::from(network.prefix_len()));
        }
    }
    // Everything outside 2000::/3 is unused, so that eighth is all of IPv6.
    share >= if six { 0.125 } else { 0.5 }
}

/// This network and those around it, the longest first.
fn upwards(network: IpNet) -> impl Iterator<Item = IpNet> {
    std::iter::successors(Some(network), IpNet::supernet)
}

impl Table {
    /// Leads servers into the VPN that comes before the one they belong to. Nothing else decides about them. Each is an
    /// address, the VPN that it is led into, and the one whose server it is.
    #[must_use]
    pub fn lead(self, servers: impl IntoIterator<Item = (IpAddr, Name, Name)>) -> Self {
        let mut servers = servers.into_iter().peekable();
        if servers.peek().is_none() {
            return self;
        }
        let entries = self.entries.into_iter();
        let mut draft = Draft {
            entries: entries.map(|entry| (entry.network, entry)).collect(),
            ..Draft::default()
        };
        for (server, through, of) in servers {
            draft.paint(Entry {
                network: server.into(),
                way: Way::Through(through),
                reason: Reason::Server(of),
                guarded: true,
            });
        }
        draft.into()
    }

    /// The longest networks first.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn at(&self, network: &IpNet) -> Option<&Entry> {
        self.entries.get(*self.places.get(network)?)
    }

    /// The entry with the longest network around this one that is shorter than `than`.
    fn above(&self, network: &IpNet, than: u8) -> Option<&Entry> {
        let most = network.prefix_len();
        self.lengths
            .iter()
            .filter(|length| **length < than && **length <= most)
            .find_map(|length| self.at(&IpNet::new(network.addr(), *length).ok()?.trunc()))
    }

    pub fn find(&self, address: IpAddr) -> Option<&Entry> {
        self.above(&IpNet::from(address), 129)
    }

    /// The entry that decides for the network around this one.
    pub fn around(&self, network: &IpNet) -> Option<&Entry> {
        self.above(network, network.prefix_len())
    }

    /// Who has at least half of all addresses of IPv4, and with that the questions for the DNS. Lists that leave out
    /// parts, or cut everything in two, count like one network for everything.
    pub fn most(&self) -> Option<&Way> {
        let mut shares: Vec<(&Way, f64)> = Vec::new();
        let mut add = |way, part| match shares.iter_mut().find(|(other, _)| *other == way) {
            Some((_, share)) => *share += part,
            None => shares.push((way, part)),
        };
        for entry in self
            .entries
            .iter()
            .filter(|entry| entry.network.addr().is_ipv4())
        {
            let part = 0.5_f64.powi(i32::from(entry.network.prefix_len()));
            add(&entry.way, part);
            // What a longer network decides does not belong to the one around it.
            if let Some(around) = self.around(&entry.network) {
                add(&around.way, -part);
            }
        }
        shares
            .into_iter()
            .find(|(_, share)| *share >= 0.5)
            .map(|(way, _)| way)
    }
}

impl From<Draft> for Table {
    fn from(draft: Draft) -> Self {
        let mut entries: Vec<Entry> = draft.entries.into_values().collect();
        entries.sort_by_key(|entry| (std::cmp::Reverse(entry.network.prefix_len()), entry.network));
        let places = entries
            .iter()
            .enumerate()
            .map(|(at, entry)| (entry.network, at));
        let mut lengths: Vec<u8> = entries
            .iter()
            .map(|entry| entry.network.prefix_len())
            .collect();
        lengths.dedup();
        Self {
            places: places.collect(),
            lengths,
            entries,
        }
    }
}

impl Draft {
    /// Decides for a whole network, also for the parts that were decided before.
    fn paint(&mut self, entry: Entry) {
        let last = IpNet::from(entry.network.broadcast());
        let inside: Vec<IpNet> = self
            .entries
            .range(entry.network..=last)
            .map(|(network, _)| *network)
            .collect();
        for network in inside {
            self.entries.remove(&network);
        }
        self.entries.insert(entry.network, entry);
    }

    /// Decides for a network, except for the parts that were decided before.
    fn fill(&mut self, entry: Entry) {
        self.entries.insert(entry.network, entry);
    }

    /// `rest` is true when everything else is guarded by the choice of the user.
    fn own(&mut self, active: &[Active<'_>], settings: &Settings, rest: bool) {
        let guard = |vpn: &Active<'_>| {
            settings
                .otherwise
                .guard
                .unwrap_or_else(|| settings.guard(vpn.name))
        };
        let counts = |vpn: &&Active<'_>| !(vpn.lost && guard(vpn) == Guard::Never);
        let says: Vec<Says<'_>> = active.iter().filter(counts).map(Says::new).collect();
        for one in &says {
            for (network, carried) in &one.networks {
                if self
                    .entries
                    .get(network)
                    .is_some_and(|entry| entry.reason != Reason::Otherwise)
                {
                    continue;
                }
                // What one leaves out is no longer its own, and belongs to the next one that carries it. A server cannot
                // send the traffic of another VPN into the open that way. Of two VPNs with the same network the one
                // that was switched on first keeps it.
                let best = says
                    .iter()
                    .filter_map(|other| Some((other, other.carries(network)?)))
                    .rev()
                    .max_by_key(|(_, by)| by.prefix_len());
                let entry = match best {
                    Some((other, by)) => {
                        if !carried && !private(&by) {
                            self.parts.insert(*network);
                        }
                        Entry {
                            network: *network,
                            way: if other.vpn.on {
                                Way::Through(other.vpn.name.clone())
                            } else {
                                Way::Block
                            },
                            reason: Reason::Own(other.vpn.name.clone()),
                            // One that may go directly does not open what another one holds as well.
                            guarded: rest
                                || says.iter().any(|also| {
                                    guard(also.vpn) != Guard::Never
                                        && also.carries(network).is_some()
                                }),
                        }
                    }
                    // Without a VPN around it there is nothing that it could be left out of.
                    None if one.leaves_out(network) => Entry {
                        network: *network,
                        way: Way::Direct,
                        reason: Reason::Own(one.vpn.name.clone()),
                        guarded: false,
                    },
                    None => continue,
                };
                self.fill(entry);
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
            // What a VPN carries or somebody blocked stays so. A hostile access point can hand out any network.
            let taken = upwards(network)
                .take_while(|around| !self.parts.contains(around))
                .filter_map(|around| self.entries.get(&around))
                .any(|entry| {
                    private(&entry.network)
                        && entry.reason != Reason::Otherwise
                        && entry.way != Way::Direct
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

/// Nothing leaves this machine but for the local network. For when it is not known what may.
pub fn closed(local: &[IpNet]) -> Table {
    let otherwise = Otherwise {
        target: Some(Target::Block),
        guard: None,
    };
    let settings = Settings {
        otherwise,
        ..Settings::default()
    };
    plan(&settings, &[], local)
}

/// Puts the table together. `local` holds the networks that this machine is connected to.
pub fn plan(settings: &Settings, active: &[Active<'_>], local: &[IpNet]) -> Table {
    let mut table = Draft::default();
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
        table.own(active, settings, false);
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
        let rest = chosen.as_ref().is_some_and(|(_, guarded)| *guarded);
        table.own(&small, settings, rest);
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
    table.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Rule;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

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
    fn a_server_behind_a_vpn_is_led_there_whatever_the_rules_say() {
        let settings = Settings {
            rules: vec![rule("203.0.113.0/24", Target::Direct, Guard::Never)],
            ..Settings::default()
        };
        let on = On(vec![
            (name("inner"), offer(&["0.0.0.0/0"]), false),
            (name("first"), offer(&["10.0.0.0/8"]), false),
        ]);
        let table = on.plan(&settings, &[]);
        let server = "203.0.113.9".parse().unwrap();
        assert_eq!(at(&table, "203.0.113.9"), "direct");
        let table = table.lead([(server, name("first"), name("inner"))]);
        assert_eq!(at(&table, "203.0.113.9"), "first!");
        assert_eq!(at(&table, "203.0.113.8"), "direct");
        assert_eq!(at(&table, "8.8.8.8"), "inner!");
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
    fn everything_in_parts_is_everything() {
        let parts = |networks: &[&str]| {
            let on = On(vec![(name("all"), offer(networks), false)]);
            on.plan(&Settings::default(), &["192.168.1.0/24"])
                .most()
                .cloned()
        };
        let all = Some(Way::Through(name("all")));
        assert_eq!(parts(&["0.0.0.0/0"]), all);
        assert_eq!(parts(&["0.0.0.0/1", "128.0.0.0/1"]), all);
        // Everything without the private networks.
        assert_eq!(
            parts(&[
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/3",
                "160.0.0.0/5",
                "168.0.0.0/6",
                "172.0.0.0/12",
                "172.32.0.0/11",
                "173.0.0.0/8",
                "174.0.0.0/7",
                "176.0.0.0/4",
                "192.0.0.0/9",
                "193.0.0.0/8",
                "194.0.0.0/7",
                "196.0.0.0/6",
                "200.0.0.0/5",
                "208.0.0.0/4"
            ]),
            all
        );
        assert_eq!(parts(&["10.0.0.0/8"]), Some(Way::Direct));
        assert_eq!(closed(&[]).most(), Some(&Way::Block));
    }

    #[test]
    fn what_is_blocked_stays_blocked_on_a_network_that_has_it() {
        let settings = Settings {
            guards: [(name("work"), Guard::Always)].into(),
            ..Settings::default()
        };
        let offered = offer(&["10.9.0.0/16"]);
        let work = name("work");
        let off = Active {
            name: &work,
            offer: &offered,
            lost: false,
            on: false,
        };
        let table = plan(&settings, &[off], &["10.9.0.0/24".parse().unwrap()]);
        assert_eq!(at(&table, "10.9.0.7"), "block!");
        let blocks = Settings {
            rules: vec![rule("10.9.0.0/16", Target::Block, Guard::Always)],
            ..Settings::default()
        };
        let table = plan(&blocks, &[], &["10.9.0.0/24".parse().unwrap()]);
        assert_eq!(at(&table, "10.9.0.7"), "block!");
        // The local network is still there when everything else is blocked.
        let table = closed(&["192.168.1.0/24".parse().unwrap()]);
        assert_eq!(
            (at(&table, "192.168.1.1"), at(&table, "1.1.1.1")),
            ("direct".to_owned(), "block!".to_owned())
        );
    }

    #[test]
    fn many_networks_are_no_work() {
        let many = name("many");
        let time = |count: u32| {
            let networks = (0..count)
                .map(|at| IpNet::new(Ipv4Addr::from(0x0b00_0000 + at * 512).into(), 24).unwrap())
                .collect();
            let offered = Offer {
                networks,
                ..Offer::default()
            };
            let on = Active {
                name: &many,
                offer: &offered,
                lost: false,
                on: true,
            };
            let began = std::time::Instant::now();
            let table = plan(&Settings::default(), &[on], &[]);
            assert!(table.entries().len() > count as usize && table.most() == Some(&Way::Direct));
            began.elapsed()
        };
        // Ten times as many may take ten times as long, and not a hundred times. A busy machine is no reason to fail.
        let best = |count| (0..3).map(|_| time(count)).min().unwrap();
        let (few, many) = (best(4000), best(40_000));
        assert!(many < few * 40, "{few:?} {many:?}");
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
        // What one leaves out still belongs to the other one, which carries everything.
        assert_eq!(at(&table, "10.9.5.1"), "all!");
        assert_eq!(at(&table, "1.1.1.1"), "all!");
    }

    #[test]
    fn what_one_vpn_leaves_out_stays_with_the_other() {
        let everything = offer(&["0.0.0.0/0"]);
        let sly = Offer {
            networks: ["198.51.100.7/32", "198.51.100.0/24", "192.168.0.0/16"]
                .map(|text| text.parse().unwrap())
                .to_vec(),
            excluded: ["198.51.100.7/32", "198.51.100.128/25", "192.168.1.0/24"]
                .map(|text| text.parse().unwrap())
                .to_vec(),
            ..Offer::default()
        };
        let (a, b) = (name("a"), name("b"));
        let vpn = |name, offer, on| Active {
            name,
            offer,
            lost: false,
            on,
        };
        let local = ["192.168.1.0/24".parse().unwrap()];
        for active in [
            [vpn(&a, &everything, true), vpn(&b, &sly, true)],
            [vpn(&b, &sly, true), vpn(&a, &everything, true)],
        ] {
            let table = plan(&Settings::default(), &active, &local);
            assert_eq!(at(&table, "198.51.100.7"), "a!");
            assert_eq!(at(&table, "198.51.100.200"), "a!");
            assert_eq!(at(&table, "198.51.100.8"), "b!");
            assert_eq!(at(&table, "192.168.1.9"), "direct");
        }
        // One that is off and always stops its traffic keeps doing that.
        let mut settings = Settings::default();
        settings.guards.insert(a.clone(), Guard::Always);
        let table = plan(
            &settings,
            &[vpn(&b, &sly, true), vpn(&a, &everything, false)],
            &[],
        );
        assert_eq!(at(&table, "198.51.100.7"), "block!");
        let table = plan(&Settings::default(), &[vpn(&b, &sly, true)], &[]);
        assert_eq!(at(&table, "198.51.100.200"), "direct");
    }

    #[test]
    fn one_that_may_go_directly_opens_nothing_of_another() {
        let (everything, some) = (offer(&["0.0.0.0/0"]), offer(&["198.51.100.0/24"]));
        let (one, part) = (name("one"), name("part"));
        let vpn = |name, offer, lost| Active {
            name,
            offer,
            lost,
            on: true,
        };
        let mut settings = Settings::default();
        settings.guards.insert(part.clone(), Guard::Never);
        let both = [vpn(&one, &everything, false), vpn(&part, &some, false)];
        assert_eq!(at(&plan(&settings, &both, &[]), "198.51.100.1"), "part!");
        assert_eq!(
            at(&plan(&settings, &both[1..], &[]), "198.51.100.1"),
            "part"
        );
        let lost = [vpn(&one, &everything, false), vpn(&part, &some, true)];
        assert_eq!(at(&plan(&settings, &lost, &[]), "198.51.100.1"), "one!");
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
        fn another_vpn_never_opens_what_was_held(
            offers in proptest::collection::vec(
                (proptest::collection::vec((any::<u32>(), 0_u8..=32), 1..6), proptest::collection::vec((any::<u32>(), 1_u8..=32), 0..6)),
                2..4,
            ),
            probes in proptest::collection::vec(any::<u32>(), 1..40),
        ) {
            let net = |(address, length): &(u32, u8)| IpNet::new(Ipv4Addr::from(*address).into(), *length).unwrap().trunc();
            let offers: Vec<Offer> = offers.iter().map(|(networks, excluded)| Offer {
                networks: networks.iter().map(net).collect(),
                excluded: excluded.iter().map(net).collect(),
                ..Offer::default()
            }).collect();
            let names: Vec<Name> = (0..offers.len()).map(|at| name(&format!("vpn{at}"))).collect();
            let active: Vec<Active<'_>> = names.iter().zip(&offers).map(|(name, offer)| Active { name, offer, lost: false, on: true }).collect();
            let all = plan(&Settings::default(), &active, &[]);
            let edges = offers.iter().flat_map(|offer| offer.networks.iter().chain(&offer.excluded)).flat_map(|network| [network.addr(), network.broadcast()]);
            let probes: Vec<IpAddr> = probes.iter().map(|bits| Ipv4Addr::from(*bits).into()).chain(edges).collect();
            for one in &active {
                let alone = plan(&Settings::default(), std::slice::from_ref(one), &[]);
                for probe in &probes {
                    if alone.find(*probe).unwrap().way != Way::Direct {
                        let entry = all.find(*probe).unwrap();
                        prop_assert!(entry.way != Way::Direct && entry.guarded, "{probe}");
                    }
                }
            }
        }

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
