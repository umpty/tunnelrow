//! What the service says about itself.

use super::{
    Answer, Condition, Instant, IpAddr, Line, Name, Reply, Service, State, Status, Way, platform,
};
use crate::store::StoreError;
use tunnelrow_core::control::{Asked, Hop, Warning};
use tunnelrow_core::plan::Reason;

/// More networks than this are only counted.
const SHOWN: usize = 12;

impl Service {
    pub(super) fn which(&self, address: IpAddr) -> Reply {
        let table = self.table();
        if let Some((router, entry)) = self.link.router_in(&table)
            && router == address
        {
            return Reply::Which(Answer {
                address,
                network: address.into(),
                way: if entry.guarded {
                    Way::Block
                } else {
                    Way::Direct
                },
                reason: Reason::Router,
                guarded: entry.guarded,
            });
        }
        match table.find(address) {
            Some(entry) => Reply::Which(Answer {
                address,
                network: entry.network,
                way: entry.way.clone(),
                reason: entry.reason.clone(),
                guarded: entry.guarded,
            }),
            None => Reply::Refused {
                reason: "nothing is decided about this address".to_owned(),
            },
        }
    }

    pub(super) fn condition(&self, hop: &Name) -> Condition {
        let Some(node) = self.nodes.get(hop) else {
            return Condition::Off;
        };
        if node.ended {
            return Condition::Ended;
        }
        if node.asked.is_some() {
            return Condition::Asks;
        }
        match (node.id, node.state) {
            (None, _) if self.link.interface.is_none() => Condition::Waiting,
            (None, _) if node.servers.iter().any(Option::is_none) => Condition::LookingUp,
            (Some(_), Some(State::Up)) => Condition::On,
            (_, Some(State::Lost)) => Condition::Lost,
            _ => Condition::Connecting,
        }
    }

    fn asked_by(&self, hop: &Name) -> Option<Asked> {
        let node = self.nodes.get(hop)?;
        let (number, question) = node.asked.clone().or_else(|| {
            let (number, change) = node.change.as_ref()?;
            Some((*number, change.question()))
        })?;
        Some(Asked {
            name: hop.clone(),
            number,
            question,
        })
    }

    pub(super) fn line(&self, name: &Name, hops: Vec<Name>) -> Line {
        let on = self.store.on().contains(name);
        let way = if hops.is_empty() {
            vec![name.clone()]
        } else {
            hops.clone()
        };
        let worst = |conditions: Vec<Condition>| {
            use Condition::{Asks, Connecting, Ended, LookingUp, Lost, On, Waiting};
            [Ended, Asks, Waiting, Lost, LookingUp, Connecting, On]
                .into_iter()
                .find(|condition| conditions.contains(condition))
        };
        let condition = if on {
            worst(way.iter().map(|hop| self.condition(hop)).collect()).unwrap_or(Condition::Off)
        } else {
            Condition::Off
        };
        let last = way
            .last()
            .and_then(|last| self.nodes.get(last))
            .filter(|_| on);
        let id = last.and_then(|node| node.id);
        let traffic = id.and_then(|id| self.engine.traffic(id));
        let profile = self.store.profile(name);
        let servers = profile.map(|profile| {
            profile
                .kind
                .servers()
                .iter()
                .map(|(endpoint, _)| endpoint.to_string())
                .collect()
        });
        let offer = self.last(name).map(|(_, offer)| offer);
        let mut networks = offer.map_or_default(|offer| offer.networks.clone());
        if let Some(wants) = self
            .last(name)
            .and_then(|(last, _)| self.claimed.get(&last))
        {
            networks.retain(|network| !wants.contains(network));
        }
        let is_on = condition == Condition::On;
        Line {
            name: name.clone(),
            group: profile.and_then(|profile| profile.group.clone()),
            kind: profile
                .map_or("chain", |profile| profile.kind.name())
                .to_owned(),
            hops: hops
                .into_iter()
                .map(|name| Hop {
                    condition: if on {
                        self.condition(&name)
                    } else {
                        Condition::Off
                    },
                    name,
                })
                .collect(),
            servers: servers.unwrap_or_default(),
            networks: networks.iter().take(SHOWN).copied().collect(),
            networks_in_all: networks.len(),
            dns: offer.map_or_default(|offer| offer.dns.clone()),
            guard: self.store.settings().guard(name),
            since: last
                .and_then(|node| node.since)
                .map(|since| since.elapsed().as_secs()),
            open: on && networks.is_empty() && condition != Condition::On,
            condition,
            agreed: id
                .and_then(|id| self.engine.health(id, Instant::now())?.agreed)
                .map(|agreed| agreed.as_secs()),
            received: traffic.map_or(0, |traffic| traffic.received),
            sent: traffic.map_or(0, |traffic| traffic.sent),
            asked: way.iter().filter(|_| on).find_map(|hop| self.asked_by(hop)),
            proved: last.and_then(|node| node.proved.clone()),
            warnings: self.warnings(way.iter().filter(|_| on)),
            unasked: on && self.unasked.contains(name),
            problem: way
                .iter()
                .filter(|_| on)
                .find_map(|hop| {
                    let node = self.nodes.get(hop)?;
                    let why = node.asked.as_ref().and_then(|(_, asked)| asked.reason());
                    why.or(node.problem.as_deref()).map(str::to_owned)
                })
                .or_else(|| self.refused_names(way.last()?).filter(|_| on))
                .or_else(|| {
                    let (arrangement, link) = self.applied.as_ref()?;
                    let (router, _) = link
                        .router_in(&arrangement.table)
                        .filter(|(_, entry)| entry.way == Way::Through(name.clone()))?;
                    Some(format!("{router} is the router of this network and stays out of this VPN, because this system checks senders strictly (rp_filter)"))
                })
                .or_else(|| {
                    // Nobody asks them then, and that is said by itself.
                    let offer = offer.filter(|_| is_on && !self.unasked.contains(name))?;
                    let carried = |server: &&IpAddr| offer.networks.iter().any(|network| network.contains(*server));
                    let server = offer.dns.iter().find(|server| !carried(server))?;
                    Some(format!("its DNS server {server} is not in a network that it carries, so names are not found"))
                }),
        }
    }

    /// What is wrong with the whole, the worst first.
    fn trouble(&self) -> Option<String> {
        let closed = self.store.why_closed().map(|why| {
            let say = if self.held {
                StoreError::Closed
            } else {
                StoreError::Unread
            };
            say(why.clone()).to_string()
        });
        let asked = "the DNS setting of this machine names tunnelrow, and no VPN wants that. Give it back with: tunnelrow off --all";
        let astray = "a route for everything leads into tunnelrow itself, so no server can be reached. Somebody added it without naming a network card";
        closed
            .or_else(|| self.problem.clone())
            .or_else(|| self.link.astray.then(|| astray.to_owned()))
            .or_else(|| {
                let stale = self.system.is_none() && platform::is_asked();
                stale.then(|| asked.to_owned())
            })
    }

    /// What is weak about these VPNs.
    fn warnings<'a>(&self, hops: impl Iterator<Item = &'a Name>) -> Vec<Warning> {
        let nodes: Vec<_> = hops.filter_map(|hop| self.nodes.get(hop)).collect();
        let ids: Vec<_> = nodes.iter().filter_map(|node| node.id).collect();
        let beside: Vec<_> = nodes
            .iter()
            .filter(|node| !node.ended && node.ipsec.as_ref().is_some_and(|ipsec| ipsec.beside))
            .collect();
        let is_shared = beside
            .iter()
            .any(|node| node.id.is_some_and(|id| self.engine.is_usual(id)));
        let all = [
            (ids.iter().any(|id| self.engine.weak(*id)), Warning::Weak),
            (
                ids.iter().any(|id| self.engine.unproven(*id)),
                Warning::Unproven,
            ),
            (!beside.is_empty() && !is_shared, Warning::Beside),
            (is_shared, Warning::SamePort),
        ];
        all.into_iter()
            .filter_map(|(is_so, warning)| is_so.then_some(warning))
            .collect()
    }

    pub(super) fn status(&self) -> Status {
        let vpns = self
            .store
            .profiles()
            .iter()
            .map(|profile| self.line(&profile.name, Vec::new()));
        let chains = self
            .store
            .settings()
            .chains
            .iter()
            .map(|chain| self.line(&chain.name, chain.hops.clone()));
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            lines: vpns.chain(chains).collect(),
            network: self.link.interface.clone(),
            guarded: self.guarded,
            dns_outside: self.dns_outside,
            disturbed: self.disturbed.is_some(),
            disturbed_ago: self.disturbed.map(|at| at.elapsed().as_secs()),
            closed: self.store.why_closed().is_some(),
            problem: self.trouble(),
        }
    }
}
