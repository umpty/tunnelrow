//! What a server may not change by itself: what is held back for a VPN, and who is asked for names. The service goes on
//! as before until the user agrees.

use super::{Name, Offer, Service};
use crate::store::StoreError;
use ipnet::IpNet;
use tunnelrow_core::kind::Question;
use tunnelrow_core::plan::private;
use tunnelrow_core::text::Domain;

/// More of them do not help anybody to decide.
const MOST_SHOWN: usize = 50;

/// The part of a sorted list that lies in a network. Networks never overlap by half, so it is one piece.
fn within(sorted: &[IpNet], network: IpNet) -> &[IpNet] {
    let place = |net: &IpNet| (net.addr(), net.prefix_len());
    let from = &sorted[sorted.partition_point(|net| place(net) < place(&network))..];
    &from[..from.partition_point(|net| net.addr() <= network.broadcast())]
}

/// Whether one of a sorted list holds all of a network. None of the list lies in another.
fn covers(sorted: &[IpNet], network: &IpNet) -> bool {
    let after = sorted.partition_point(|net| net.addr() <= network.addr());
    after > 0 && sorted[after - 1].contains(network)
}

fn sorted(mut networks: Vec<IpNet>) -> Vec<IpNet> {
    networks.sort_unstable_by_key(|net| (net.addr(), net.prefix_len()));
    networks
}

/// What is left of a network without those that lie in it.
fn minus(network: IpNet, holes: &[IpNet], left: &mut Vec<IpNet>) {
    match holes.first() {
        None => left.push(network),
        Some(hole) if *hole == network => {}
        Some(_) => {
            let halves = network.subnets(network.prefix_len() + 1);
            for half in halves.into_iter().flatten() {
                minus(half, within(holes, half), left);
            }
        }
    }
}

/// The networks that a VPN carries, without those that it leaves out.
fn carried(offer: &Offer) -> Vec<IpNet> {
    let holes = sorted(offer.excluded.clone());
    let mut all = Vec::new();
    for network in &offer.networks {
        minus(*network, within(&holes, *network), &mut all);
    }
    sorted(IpNet::aggregate(&all))
}

/// What an earlier offer carried and this one does not.
fn missing(before: &Offer, now: &Offer) -> Vec<IpNet> {
    let now = carried(now);
    let mut left = Vec::new();
    for network in carried(before) {
        if !covers(&now, &network) {
            minus(network, within(&now, network), &mut left);
        }
    }
    sorted(IpNet::aggregate(&left))
}

/// What a server gave up and is still held.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Opens {
    networks: Vec<IpNet>,
    domains: Vec<Domain>,
    /// It names nobody any more who is asked for names.
    names: bool,
}

/// Everything that a yes is for. The user sees the beginning of a long list and how long it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Change {
    /// Names that the server wants.
    domains: Vec<Domain>,
    opens: Opens,
}

impl Change {
    pub(super) fn question(&self) -> Question {
        let networks = &self.opens.networks;
        Question::Change {
            domains: self.domains.clone(),
            networks: networks.iter().take(MOST_SHOWN).copied().collect(),
            in_all: networks.len(),
            gone: self.opens.domains.clone(),
            names: self.opens.names,
        }
    }
}

/// Whether names under one domain are also names under the other.
fn lies_in(domain: &Domain, around: &Domain) -> bool {
    let (domain, around) = (domain.to_string(), around.to_string());
    let rest = domain.strip_suffix(&around);
    rest.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// An offer that still holds everything from before, and what of that the server gave up. Names in `waiting` were never
/// looked up at the server, because the user did not agree.
pub(super) fn keep(before: &Offer, now: &Offer, waiting: &[Domain]) -> (Offer, Opens) {
    let mut kept = now.clone();
    let mut networks = missing(before, now);
    kept.excluded.retain(|hole| !covers(&networks, hole));
    kept.networks.extend(&networks);
    // The network between the VPN and its server. It differs from server to server, so nobody is asked about it.
    let between: Vec<&IpNet> = before
        .networks
        .iter()
        .filter(|around| private(around) && before.addresses.iter().any(|own| around.contains(own)))
        .collect();
    networks.retain(|network| !between.iter().any(|around| around.contains(network)));
    let names = now.dns.is_empty() && !before.dns.is_empty();
    if names {
        kept.dns.clone_from(&before.dns);
    }
    let is_gone = |domain: &&Domain| {
        !now.domains.iter().any(|around| lies_in(domain, around))
            && !waiting.contains(domain)
            && !is_public(domain)
    };
    let domains: Vec<Domain> = before.domains.iter().filter(is_gone).cloned().collect();
    kept.domains.extend(domains.iter().cloned());
    let opens = Opens {
        networks,
        domains,
        names,
    };
    (kept, opens)
}

/// A name under which everybody can have one, such as `com` or `co.uk`. A name that no list knows, such as `corp`,
/// belongs to whoever made it up.
fn is_public(domain: &Domain) -> bool {
    let name = domain.to_string();
    psl::suffix(name.as_bytes())
        .is_some_and(|suffix| suffix.is_known() && suffix.as_bytes().len() == name.len())
}

/// What a server wants to look up names for, sorted out.
#[derive(Default)]
pub(super) struct Wishes {
    pub(super) taken: Vec<Domain>,
    /// Only once the user agreed.
    pub(super) asked: Vec<Domain>,
    /// Never.
    pub(super) refused: Vec<Domain>,
}

impl Service {
    /// `is_beside` is true when another VPN carries everything, and with that would answer these names.
    pub(super) fn wishes(&self, name: &Name, offer: &Offer, is_beside: bool) -> Wishes {
        let mut wishes = Wishes::default();
        let file = self
            .store
            .profile(name)
            .map(|profile| &profile.offer.domains);
        for domain in &offer.domains {
            let is_known = file.is_some_and(|file| file.contains(domain))
                || self.store.agreed(name).contains(domain);
            let place = if is_public(domain) {
                &mut wishes.refused
            } else if is_beside && !is_known {
                &mut wishes.asked
            } else {
                &mut wishes.taken
            };
            place.push(domain.clone());
        }
        wishes
    }

    /// Puts what servers want before the user, or takes it away when it does not matter any more. Anything that is
    /// different is a new question with a new number.
    pub(super) fn ask_changes(&mut self) {
        for (name, node) in &mut self.nodes {
            let change = Change {
                domains: self.wanted.get(name).cloned().unwrap_or_default(),
                opens: node.opens.clone(),
            };
            if change == Change::default() || node.declined.as_ref() == Some(&change) {
                node.change = None;
            } else if node
                .change
                .as_ref()
                .is_none_or(|(_, before)| *before != change)
            {
                self.turn += 1;
                node.change = Some((self.turn, change));
            }
        }
    }

    /// The user answers such a question. A yes is for what belonged to its number, and for nothing that came after it.
    pub(super) fn change(&mut self, name: &Name, agrees: bool) -> Result<(), String> {
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        let Some((_, change)) = node.change.take() else {
            return Ok(());
        };
        if !agrees {
            node.declined = Some(change);
            return Ok(());
        }
        if node.opens != change.opens {
            self.ask_changes();
            return Err("the server changed it in the meantime. Look at it again".to_owned());
        }
        let raw = node.raw.clone();
        let failed = |error: StoreError| error.to_string();
        if !change.domains.is_empty() {
            self.store.agree(name, change.domains).map_err(failed)?;
            self.wanted.remove(name);
        }
        if let Some(raw) = raw.filter(|_| change.opens != Opens::default()) {
            self.store.offered(name, raw.clone()).map_err(failed)?;
            return self.offered(name, raw);
        }
        self.arrange()
    }

    /// Where the names go that a VPN wants and does not get, for the user.
    pub(super) fn refused_names(&self, name: &Name) -> Option<String> {
        let refused = self.refused.get(name)?;
        let names: Vec<String> = refused.iter().take(4).map(ToString::to_string).collect();
        Some(format!(
            "its server wants to look up every name under {}, which belongs to everybody. Those are asked elsewhere",
            names.join(", ")
        ))
    }
}

/// For a VPN that is not connected yet and will carry everything: its server says who is asked for names, and until
/// then nobody is.
pub(super) fn waits_for_names(offer: &Offer, has_connected: bool) -> bool {
    offer.dns.is_empty() && !has_connected
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::IpAddr;

    fn offer(networks: &[&str], excluded: &[&str]) -> Offer {
        let nets = |texts: &[&str]| texts.iter().map(|text| text.parse().unwrap()).collect();
        Offer {
            networks: nets(networks),
            excluded: nets(excluded),
            ..Offer::default()
        }
    }

    fn texts(networks: &[IpNet]) -> Vec<String> {
        networks.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn what_was_held_stays_held() {
        let all = offer(&["0.0.0.0/0"], &[]);
        let some = offer(&["10.0.0.0/8"], &[]);
        let (kept, opens) = keep(&some, &all, &[]);
        let lost = opens.networks;
        assert!(lost.is_empty() && kept == all);
        let (kept, Opens { networks: lost, .. }) = keep(&all, &some, &[]);
        assert_eq!(texts(&IpNet::aggregate(&kept.networks)), ["0.0.0.0/0"]);
        assert_eq!(lost.len(), 8);
        // A new exception is as good as a network that is gone.
        let holes = offer(&["0.0.0.0/0"], &["198.51.100.0/24", "10.0.0.0/8"]);
        let (kept, Opens { networks: lost, .. }) =
            keep(&offer(&["0.0.0.0/0"], &["10.0.0.0/8"]), &holes, &[]);
        assert_eq!(texts(&lost), ["198.51.100.0/24"]);
        assert_eq!(texts(&kept.excluded), ["10.0.0.0/8"]);
    }

    #[test]
    fn another_network_between_the_two_is_no_question() {
        let mut before = offer(&["10.8.0.0/24", "10.20.0.0/16"], &[]);
        before.addresses = vec!["10.8.0.2".parse().unwrap()];
        before.dns = vec!["10.8.0.1".parse().unwrap()];
        let now = offer(&["10.9.0.0/24", "10.20.0.0/16"], &[]);
        let (kept, opens) = keep(&before, &now, &[]);
        let (lost, names) = (opens.networks, opens.names);
        assert!(lost.is_empty() && kept.networks.len() == 3);
        assert!(names && kept.dns == before.dns);
    }

    #[test]
    fn domains_stay_until_the_user_agrees() {
        let with = |domains: &[&str]| Offer {
            domains: domains.iter().map(|name| name.parse().unwrap()).collect(),
            ..offer(&["10.0.0.0/8"], &[])
        };
        let before = with(&["corp.example", "lab.example", "waits.example", "com"]);
        let waiting = ["waits.example".parse().unwrap()];
        let (kept, opens) = keep(&before, &with(&["example.net", "lab.example"]), &waiting);
        assert_eq!(
            kept.domains,
            with(&["example.net", "lab.example", "corp.example"]).domains
        );
        assert_eq!(opens.domains, with(&["corp.example"]).domains);
        // One around it answers the same names.
        let (kept, opens) = keep(&with(&["a.corp.example"]), &with(&["corp.example"]), &[]);
        assert_eq!((kept.domains.len(), opens), (1, Opens::default()));
        let (_, opens) = keep(&with(&["xcorp.example"]), &with(&["corp.example"]), &[]);
        assert_eq!(opens.domains.len(), 1);
    }

    #[test]
    fn a_long_list_says_how_long_it_is() {
        let networks: Vec<IpNet> = (0..60)
            .map(|at| format!("198.51.100.{at}/32").parse().unwrap())
            .collect();
        let made = |count: usize| Change {
            opens: Opens {
                networks: networks[..count].to_vec(),
                ..Opens::default()
            },
            ..Change::default()
        };
        let Question::Change {
            networks: shown,
            in_all,
            ..
        } = made(60).question()
        else {
            panic!("a change")
        };
        assert_eq!((shown.len(), in_all), (MOST_SHOWN, 60));
        assert_ne!(made(59), made(60));
    }

    #[test]
    fn names_that_belong_to_everybody() {
        for (name, is) in [
            ("com", true),
            ("co.uk", true),
            ("github.io", true),
            ("corp.example.com", false),
            ("example.co.uk", false),
            ("corp", false),
            ("internal.lan", false),
        ] {
            assert_eq!(is_public(&name.parse().unwrap()), is, "{name}");
        }
    }

    #[test]
    fn many_networks_take_little_time() {
        let many = |third: u8| {
            let nets: Vec<String> = (0..4096_u32)
                .map(|at| format!("10.{}.{}.{third}/32", at >> 8, at & 255))
                .collect();
            nets
        };
        let (one, two) = (many(1), many(2));
        let texts = |all: &[String]| all.iter().map(|net| net.parse().unwrap()).collect();
        let made = |networks: &[String], excluded: &[String]| Offer {
            networks: texts(networks),
            excluded: texts(excluded),
            ..Offer::default()
        };
        let start = std::time::Instant::now();
        let (kept, Opens { networks: lost, .. }) = keep(&made(&one, &[]), &made(&two, &one), &[]);
        assert_eq!((kept.networks.len(), lost.len()), (8192, 4096));
        assert_eq!(kept.excluded, []);
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    }

    proptest! {
        #[test]
        fn nothing_that_was_held_opens(
            before in proptest::collection::vec((any::<u32>(), 0_u8..=32, any::<bool>()), 1..8),
            now in proptest::collection::vec((any::<u32>(), 0_u8..=32, any::<bool>()), 0..8),
            probes in proptest::collection::vec(any::<u32>(), 0..30),
        ) {
            let made = |all: &[(u32, u8, bool)]| {
                let net = |address: u32, length| IpNet::new(IpAddr::V4(address.into()), length).unwrap().trunc();
                let pick = |excluded| all.iter().filter(|(_, _, one)| *one == excluded).map(|(address, length, _)| net(*address, *length)).collect();
                Offer { networks: pick(false), excluded: pick(true), ..Offer::default() }
            };
            // The longest network decides, and an exception wins from the same network.
            let carries = |offer: &Offer, address: IpAddr| {
                let longest = |list: &[IpNet]| list.iter().filter(|net| net.contains(&address)).map(IpNet::prefix_len).max();
                match (longest(&offer.networks), longest(&offer.excluded)) {
                    (Some(own), Some(hole)) => own > hole,
                    (own, _) => own.is_some(),
                }
            };
            let (before, now) = (made(&before), made(&now));
            let (kept, Opens { networks: lost, .. }) = keep(&before, &now, &[]);
            let edges = before.networks.iter().chain(&before.excluded).chain(&now.networks).chain(&now.excluded).flat_map(|net| [net.addr(), net.broadcast()]);
            for address in probes.into_iter().map(|bits| IpAddr::V4(bits.into())).chain(edges) {
                let (was, is) = (carries(&before, address), carries(&now, address));
                prop_assert_eq!(carries(&kept, address), was || is, "{}", address);
                prop_assert_eq!(lost.iter().any(|net| net.contains(&address)), was && !is, "{}", address);
            }
        }
    }
}
