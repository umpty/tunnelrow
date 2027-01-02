//! Making the network of this machine fit what is switched on.

use super::CHECK;
use super::agree::waits_for_names;
use super::{
    Active, Arrangement, BTreeMap, DNS_PORT, DNS4, DNS6, Device, Dns, Endpoint, Guard, Holds, Id,
    Instant, IpAddr, Journal, Name, Offer, Protocol, Questions, Resolver, Server, Service,
    SocketAddr, State, System, Table, Way, down, plan, platform, threads,
};
use tunnelrow_client::places;
use tunnelrow_core::plan::closed;
use tunnelrow_system::device::wait_until_gone;

/// Stands for ours in the rules of the firewall while there is none.
const NO_INTERFACE: &str = "tunnelrow0";

impl Service {
    /// The offer of a VPN or of the last VPN of a chain, and the node that carries it.
    pub(super) fn last(&self, name: &Name) -> Option<(Name, &Offer)> {
        let last = self.store.hops(name)?.pop()?;
        let offer = self.store.offer(&last)?;
        Some((last, offer))
    }

    pub(super) fn lost(&self, name: &Name) -> bool {
        let hops = self.store.hops(name).unwrap_or_default();
        hops.iter().any(|hop| {
            self.nodes
                .get(hop)
                .is_some_and(|node| node.ended || node.state.is_some_and(down))
        })
    }

    pub(super) fn table(&self) -> Table {
        let settings = self.store.settings();
        // What a server wants of another VPN stays there until the user agrees.
        let claims = self.claims();
        let without: BTreeMap<Name, Offer> = claims
            .iter()
            .filter_map(|(name, wants)| {
                let mut offer = self.store.offer(name)?.clone();
                offer.networks.retain(|network| !wants.contains(network));
                Some((name.clone(), offer))
            })
            .collect();
        let one = |name, on| {
            let (last, offer) = self.last(name)?;
            let offer = without.get(&last).unwrap_or(offer);
            Some(Active {
                name,
                offer,
                lost: self.lost(name),
                on,
            })
        };
        let on = self.store.on();
        let off = settings
            .guards
            .iter()
            .filter(|(name, guard)| **guard == Guard::Always && !on.contains(name));
        let active: Vec<Active<'_>> = on
            .iter()
            .filter_map(|name| one(name, true))
            .chain(off.filter_map(|(name, _)| one(name, false)))
            .collect();
        let behind = self.nodes.iter().filter_map(|(name, node)| {
            let via = node.via.as_ref()?;
            let servers = node.opened.iter().map(|server| server.address.ip());
            Some(servers.map(|server| (server, via.clone(), name.clone())))
        });
        plan(settings, &active, &self.link.networks).lead(behind.flatten())
    }

    pub(super) fn id(&self, name: &Name) -> Option<Id> {
        self.nodes.get(&self.last(name)?.0)?.id
    }

    /// Who answers questions for the DNS, and which questions come to us at all.
    pub(super) fn resolvers(&mut self, table: &Table) -> (Vec<Resolver>, Option<Dns>) {
        let whole = table.most().cloned();
        let mut resolvers = Vec::new();
        let mut domains = Vec::new();
        let mut servers: Vec<IpAddr> = Vec::new();
        self.dns_outside = false;
        let mut unasked = Vec::new();
        let (mut wanted, mut refused) = (BTreeMap::new(), BTreeMap::new());
        let mut all = false;
        let mut six = [false; 2];
        for name in self.store.on().to_vec() {
            let (Some((last, offer)), id) = (self.last(&name), self.id(&name)) else {
                continue;
            };
            let default = whole == Some(Way::Through(name.clone()));
            let is_beside = !default && matches!(whole, Some(Way::Through(_)));
            let wishes = self.wishes(&last, offer, is_beside && System::splits_dns());
            let taken = wishes.taken;
            for (list, wishes) in [(&mut wanted, wishes.asked), (&mut refused, wishes.refused)] {
                if !wishes.is_empty() && !default {
                    list.insert(last.clone(), wishes);
                }
            }
            let known = self
                .store
                .profile(&last)
                .is_some_and(|profile| profile.kind.knows_offer());
            let waits = default && waits_for_names(offer, known || self.store.has_connected(&last));
            // Nobody answers then.
            six[0] |= waits;
            all |= waits || default && !offer.dns.is_empty();
            let outside = default && offer.dns.is_empty() && !waits;
            let mut asked = Vec::new();
            if default || System::splits_dns() {
                asked = offer.resolvers(default);
                asked.retain(|(domain, _)| domain.as_ref().is_none_or(|one| taken.contains(one)));
            }
            if asked.is_empty() && !(offer.dns.is_empty() && offer.names.is_empty()) {
                unasked.push(name.clone());
            }
            for (domain, server) in asked {
                six[usize::from(server.is_ipv6())] = true;
                domains.extend(domain.clone().filter(|domain| !domains.contains(domain)));
                if let Some(tunnel) = id {
                    resolvers.push(Resolver {
                        domain,
                        tunnel,
                        server,
                    });
                }
            }
            self.dns_outside |= outside;
        }
        self.unasked = unasked;
        (self.wanted, self.refused) = (wanted, refused);
        if six[0] {
            servers.push(DNS4.into());
        }
        if six[1] {
            servers.push(DNS6.into());
        }
        let questions = if all {
            Questions::All
        } else {
            Questions::Only(domains.clone())
        };
        let possible = all || !domains.is_empty() && System::splits_dns();
        (
            resolvers,
            (possible && !servers.is_empty()).then_some(Dns { servers, questions }),
        )
    }

    /// Servers that we have to reach ourselves, over the network of this machine.
    pub(super) fn outside(&self) -> Vec<Server> {
        let mut servers = Vec::new();
        let mut asks = false;
        for (name, node) in self.nodes.iter().filter(|(_, node)| node.via.is_none()) {
            let Some(profile) = self.store.profile(name) else {
                continue;
            };
            for (at, (endpoint, protocol)) in profile.kind.servers().into_iter().enumerate() {
                let found = node.servers.get(at).copied().flatten();
                let named = match endpoint {
                    Endpoint::Address(address) => Some(address),
                    Endpoint::Name(..) => {
                        // The question for its name leaves in the open, so only until there is an answer that works.
                        asks |= !node.ended && node.state != Some(State::Up);
                        None
                    }
                };
                servers.extend(
                    [found, named]
                        .into_iter()
                        .flatten()
                        .map(|address| Server { address, protocol }),
                );
            }
            asks |= node.asking;
            servers.extend(node.opened.iter().copied());
        }
        servers.extend(self.leaving.iter().flat_map(|one| one.servers.clone()));
        if asks {
            servers.extend(self.link.resolvers.iter().map(|server| Server {
                address: SocketAddr::new(*server, DNS_PORT),
                protocol: Protocol::Udp,
            }));
        }
        servers.sort_unstable();
        servers.dedup();
        servers
    }

    pub(super) fn arrange(&mut self) -> Result<(), String> {
        if self.store.why_closed().is_some() {
            return self.close_all();
        }
        let table = self.table();
        let mut names: Vec<(Name, Id)> = self
            .store
            .on()
            .iter()
            .filter_map(|name| Some((name.clone(), self.id(name)?)))
            .collect();
        for via in self.nodes.values().filter_map(|node| node.via.as_ref()) {
            // It can be on only as a part of the chain.
            if let Some(id) = self.nodes.get(via).and_then(|node| node.id)
                && !names.iter().any(|(name, _)| name == via)
            {
                names.push((via.clone(), id));
            }
        }
        let (resolvers, dns) = self.resolvers(&table);
        self.ask_changes();
        self.engine.arrange(table.clone(), names, resolvers);
        if table.entries().iter().all(|entry| entry.way == Way::Direct) && self.nodes.is_empty() {
            self.disturbed = None;
            return self.leave(false);
        }
        let mtu = self
            .nodes
            .values()
            .filter_map(|node| self.engine.mtu(node.id?))
            .min();
        let mtu = mtu.or(self.mtu).unwrap_or(1280);
        self.mtu = Some(mtu);
        let servers = self.outside();
        let arrangement = Arrangement {
            table,
            servers,
            mtu,
            dns,
        };
        if self
            .applied
            .as_ref()
            .is_some_and(|(before, link)| *before == arrangement && *link == self.link)
        {
            return Ok(());
        }
        let result = self.apply(&arrangement);
        self.show_guard();
        self.applied = result.is_ok().then(|| (arrangement, self.link.clone()));
        self.problem = result.as_ref().err().cloned();
        self.failed = result.is_err().then(Instant::now);
        result
    }

    /// Nothing may leave while it is not known what was on. When nothing was held before, nothing is now.
    fn close_all(&mut self) -> Result<(), String> {
        if !self.held {
            return Ok(());
        }
        let arrangement = Arrangement {
            table: closed(&self.link.networks),
            mtu: 1280,
            // Nobody answers these. They do not go to the network either.
            dns: Some(Dns {
                servers: vec![DNS4.into()],
                questions: Questions::All,
            }),
            ..Arrangement::default()
        };
        self.engine
            .arrange(arrangement.table.clone(), Vec::new(), Vec::new());
        if self
            .applied
            .as_ref()
            .is_some_and(|(before, link)| *before == arrangement && *link == self.link)
        {
            return Ok(());
        }
        let result = self.apply(&arrangement);
        self.show_guard();
        self.failed = result.is_err().then(Instant::now);
        self.applied = result.is_ok().then(|| (arrangement, self.link.clone()));
        result
    }

    /// Leaves a sign for programs without rights. They need it most when this service does not answer.
    fn show_guard(&mut self) {
        let guarded = self.system.as_ref().is_some_and(System::guards);
        self.guarded = guarded;
        let sign = places::held();
        let shown = if guarded {
            std::fs::write(&sign, "")
        } else {
            std::fs::remove_file(&sign)
        };
        if let Err(error) = shown.or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound && !guarded {
                Ok(())
            } else {
                Err(error)
            }
        }) {
            self.log(&format!("{}: {error}", sign.display()));
        }
    }

    /// Looks whether another program took something of the arrangement away, and puts it back.
    pub(super) fn look_after(&mut self) {
        let began = Instant::now();
        if began < self.checked {
            return;
        }
        let Some(system) = self.system.as_mut() else {
            return;
        };
        let holds = system.holds();
        // Very long lists take a while to look at.
        self.checked = began + CHECK.max(began.elapsed() * 50);
        if holds == Holds::All {
            return;
        }
        self.applied = None;
        let again = self.arrange();
        let what = match holds {
            Holds::Open => "the firewall",
            Holds::Unled => "the rules for routing, and the traffic was stopped",
            Holds::All | Holds::Again => {
                self.report(|_| again);
                return;
            }
        };
        match again {
            Ok(()) => {
                // Only this one could let something out.
                if holds == Holds::Open {
                    self.disturbed = Some(Instant::now());
                }
                self.log(&format!("another program changed {what}. It is put back"));
            }
            Err(problem) => self.log(&format!(
                "another program changed {what}. It could not be put back: {problem}"
            )),
        }
    }

    pub(super) fn apply(&mut self, arrangement: &Arrangement) -> Result<(), String> {
        let system = self
            .system
            .get_or_insert_with(|| System::new(NO_INTERFACE, Journal::open(places::journal())));
        if self.device.is_none() {
            let opened = Device::open().and_then(|(device, reader)| {
                Ok((device, threads::listen_near(reader, &self.events)?))
            });
            match opened {
                Ok((device, reader)) => {
                    system.lead_into(device.name());
                    self.reader = Some(reader);
                    self.device = Some(device);
                }
                Err(error) => {
                    // Without an interface nothing goes into a VPN. What belongs there does not leave either.
                    let held = system.hold(arrangement, &self.link).err();
                    let held = held.map_or_else(String::new, |error| format!(", and {error}"));
                    return Err(format!("no network interface could be made: {error}{held}"));
                }
            }
        }
        system
            .apply(arrangement, &self.link)
            .map_err(|error| error.to_string())
    }

    /// Takes everything back that was changed in the system.
    pub(super) fn leave(&mut self, guard: bool) -> Result<(), String> {
        self.applied = None;
        self.mtu = None;
        let was_guarded = std::mem::take(&mut self.guarded);
        let name = self.device.take().map(|device| device.name().to_owned());
        if let Some(reader) = self.reader.take() {
            // The interface is only gone when the thread has let go of it.
            let _ = reader.join();
        }
        if let Some(name) = name {
            wait_until_gone(&name);
        }
        self.problem = None;
        self.failed = None;
        let left = match self.system.take() {
            Some(system) => system.restore(guard),
            // The guard of an earlier run.
            None if was_guarded && !guard => {
                platform::recover(Journal::open(places::journal()), false).map(drop)
            }
            None => Ok(()),
        };
        if !guard && left.is_ok() {
            self.show_guard();
        }
        left.map_err(|error| {
            self.guarded = was_guarded;
            self.problem = Some(error.to_string());
            error.to_string()
        })
    }

    /// The machine has another network, or none.
    pub(super) fn moved(&mut self) {
        // The VPN of the system changes the network when it comes or goes.
        self.look_beside();
        let mut link = platform::link(self.device.as_ref().map(Device::name));
        if link.resolvers.is_empty()
            && (&link.interface, link.gateway4) == (&self.link.interface, self.link.gateway4)
        {
            // Only our own server is named now, so the ones of this network are those from before.
            link.resolvers.clone_from(&self.link.resolvers);
        }
        if link == self.link {
            // The system also forgets routes when an address goes and comes back.
            if self
                .system
                .as_mut()
                .is_some_and(|system| !system.complete())
            {
                self.applied = None;
                self.report(Self::arrange);
            }
            return;
        }
        // Everything that this network has to know is told again.
        self.applied = None;
        if let Some(system) = self.system.as_mut() {
            system.renew();
        }
        let elsewhere = (
            &link.interface,
            link.address4,
            link.gateway4,
            link.gateway6,
            link.mtu,
        ) != (
            &self.link.interface,
            self.link.address4,
            self.link.gateway4,
            self.link.gateway6,
            self.link.mtu,
        );
        self.link = link;
        if elsewhere {
            for node in self.nodes.values_mut() {
                node.looked = None;
                if node.running.is_none()
                    && !node.ended
                    && let Some(id) = node.id.take()
                {
                    self.engine.remove(id);
                }
            }
            self.sweep();
            self.renew();
        }
        self.report(Self::arrange);
        self.start_all();
    }
}
