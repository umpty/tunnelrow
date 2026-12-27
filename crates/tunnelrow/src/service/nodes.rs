//! The VPNs that run: starting them, stopping them, and finding their servers.

use super::{
    Arc, AtomicBool, BTreeMap, DNS_PORT, Endpoint, Id, Instant, IpAddr, Kind, LOOKUP_LIFE, Lookup,
    Name, Node, Offer, Ordering, Secrets, Service, SocketAddr, Store, WireGuard, dns, socket,
    threads, wireguard_index,
};

impl Service {
    /// The VPNs that have to run, each with the one before it.
    pub(super) fn wanted(store: &Store, on: &[Name]) -> Result<Vec<(Name, Option<Name>)>, String> {
        let mut wanted: Vec<(Name, Option<Name>)> = Vec::new();
        for name in on {
            let mut via = None;
            for hop in store.hops(name).unwrap_or_default() {
                match wanted.iter().find(|(other, _)| *other == hop) {
                    Some((_, other)) if *other != via => {
                        let place = |via: &Option<Name>| {
                            via.as_ref()
                                .map_or("directly".to_owned(), |via| format!("through {via}"))
                        };
                        return Err(format!(
                            "{hop} cannot run {} and {} at the same time",
                            place(other),
                            place(&via)
                        ));
                    }
                    Some(_) => {}
                    None => wanted.push((hop.clone(), via)),
                }
                via = Some(hop);
            }
        }
        Ok(wanted)
    }

    /// Starts and stops what is needed, and makes the system fit.
    pub(super) fn refresh(&mut self) -> Result<(), String> {
        let wanted = Self::wanted(&self.store, self.store.on())?;
        let gone: Vec<Name> = self
            .nodes
            .iter()
            .filter(|(name, node)| {
                !wanted
                    .iter()
                    .any(|(other, via)| other == *name && *via == node.via)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in gone {
            self.stop(&name);
        }
        for (name, via) in wanted {
            self.nodes.entry(name).or_insert_with(|| Node {
                via,
                id: None,
                servers: Vec::new(),
                sockets: Vec::new(),
                alive: Arc::new(AtomicBool::new(true)),
                state: None,
                problem: None,
                looked: None,
                since: None,
                tickets: BTreeMap::new(),
            });
        }
        self.arrange()?;
        self.start_all();
        Ok(())
    }

    pub(super) fn stop(&mut self, name: &Name) {
        if let Some(node) = self.nodes.remove(name)
            && let Some(id) = node.id
        {
            self.engine.remove(id);
        }
        // What ran through it went with it.
        let engine = &self.engine;
        for node in self.nodes.values_mut() {
            if node.id.is_some_and(|id| engine.mtu(id).is_none()) {
                node.id = None;
                node.state = None;
                node.sockets.clear();
            }
        }
    }

    pub(super) fn start_all(&mut self) {
        let mut started = true;
        while started {
            started = false;
            for name in self.nodes.keys().cloned().collect::<Vec<_>>() {
                started |= self.nodes.get(&name).is_some_and(|node| node.id.is_none())
                    && self.start(&name);
            }
        }
    }

    /// Starts a VPN when everything that it needs is known. True when it runs.
    pub(super) fn start(&mut self, name: &Name) -> bool {
        let Some(profile) = self.store.profile(name).cloned() else {
            return false;
        };
        let Kind::WireGuard(wireguard) = &profile.kind;
        let Some(node) = self.nodes.get_mut(name) else {
            return false;
        };
        if node.servers.len() != wireguard.peers.len() {
            node.servers = vec![None; wireguard.peers.len()];
        }
        for (place, peer) in node.servers.iter_mut().zip(&wireguard.peers) {
            if let Endpoint::Address(address) = peer.endpoint {
                *place = Some(address);
            }
        }
        let via = node.via.clone();
        if node.servers.iter().any(Option::is_none) {
            self.look_up(name);
            return false;
        }
        let servers: Vec<SocketAddr> = node.servers.iter().flatten().copied().collect();
        let outer = match &via {
            Some(via) => match self.nodes.get(via).and_then(|node| node.id) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        match self.connect(name, &servers, outer, wireguard, &profile.offer) {
            Ok(()) => {
                if let Err(problem) = self.arrange() {
                    self.log(&problem);
                }
                true
            }
            Err(problem) => {
                if let Some(node) = self.nodes.get_mut(name) {
                    node.problem = Some(problem);
                }
                false
            }
        }
    }

    pub(super) fn connect(
        &mut self,
        name: &Name,
        servers: &[SocketAddr],
        via: Option<Id>,
        wireguard: &tunnelrow_core::profile::WireGuard,
        offer: &Offer,
    ) -> Result<(), String> {
        let interface = match (&via, &self.link.interface) {
            (None, None) => return Err("this machine has no network".to_owned()),
            (_, interface) => interface.clone().unwrap_or_default(),
        };
        let Some(Secrets::WireGuard {
            private_key,
            shared_keys,
        }) = self.store.secrets(name)
        else {
            return Err("its keys are gone. Import it again".to_owned());
        };
        let index = wireguard_index(&mut self.index);
        let adapter = WireGuard::new(wireguard, private_key, shared_keys, servers, index);
        let id = self
            .engine
            .add(Box::new(adapter), offer.clone(), via, self.link.mtu)
            .map_err(|error| error.to_string())?;
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        node.id = Some(id);
        node.problem = None;
        node.alive.store(false, Ordering::Relaxed);
        node.alive = Arc::new(AtomicBool::new(true));
        node.sockets.clear();
        if via.is_none() {
            for six in [false, true] {
                let Some(server) = servers.iter().find(|server| server.is_ipv6() == six) else {
                    continue;
                };
                let opened =
                    socket::outside(*server, &interface)
                        .map(Arc::new)
                        .and_then(|socket| {
                            threads::listen_far(id, &socket, &node.alive, &self.events)?;
                            Ok(socket)
                        });
                match opened {
                    Ok(socket) => node.sockets.push((six, socket)),
                    Err(error) => {
                        node.id = None;
                        self.engine.remove(id);
                        return Err(format!("no way to the server: {error}"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Asks for the address of a server by name: in the network of this machine, or inside the VPN before it.
    pub(super) fn look_up(&mut self, name: &Name) {
        let now = Instant::now();
        let Some(Kind::WireGuard(wireguard)) =
            self.store.profile(name).map(|profile| profile.kind.clone())
        else {
            return;
        };
        let Some(node) = self.nodes.get_mut(name) else {
            return;
        };
        if node
            .looked
            .is_some_and(|looked| now.duration_since(looked) < LOOKUP_LIFE)
        {
            return;
        }
        node.looked = Some(now);
        let via = node.via.clone();
        for ticket in std::mem::take(&mut node.tickets).into_keys() {
            self.engine.forget(ticket);
        }
        let mut output = Vec::new();
        for (at, peer) in wireguard.peers.iter().enumerate() {
            let Endpoint::Name(domain, _) = &peer.endpoint else {
                continue;
            };
            let Some(via) = &via else {
                let servers = self.link.resolvers.clone();
                let interface = self.link.interface.clone().unwrap_or_default();
                threads::look_up(
                    Lookup {
                        vpn: name.clone(),
                        peer: at,
                        domain: domain.clone(),
                        servers,
                        interface,
                    },
                    &self.events,
                );
                continue;
            };
            let Some(outer) = self.nodes.get(via).and_then(|node| node.id) else {
                continue;
            };
            let Some(offer) = self.store.profile(via).map(|profile| &profile.offer) else {
                continue;
            };
            let Some(server) = offer.dns.first().copied() else {
                let problem = format!(
                    "its server is {domain}, and {via} names no DNS server to look that up"
                );
                if let Some(node) = self.nodes.get_mut(name) {
                    node.problem = Some(problem);
                }
                continue;
            };
            for kind in [dns::A, dns::AAAA] {
                if offer.address(kind == dns::AAAA).is_none() {
                    continue;
                }
                let id = threads::random();
                let question = dns::ask(id, domain, kind);
                let ticket = self.engine.ask(
                    outer,
                    SocketAddr::new(server, DNS_PORT),
                    &question,
                    now,
                    &mut output,
                );
                if let (Some(ticket), Some(node)) = (ticket, self.nodes.get_mut(name)) {
                    node.tickets.insert(ticket, (at, id));
                }
            }
        }
        self.send(output);
    }

    /// Takes the answer to a question that was asked inside a VPN.
    pub(super) fn answered(&mut self, ticket: u16, data: &[u8]) {
        let Some(name) = self
            .nodes
            .iter()
            .find(|(_, node)| node.tickets.contains_key(&ticket))
            .map(|(name, _)| name.clone())
        else {
            return;
        };
        let Some((at, id)) = self
            .nodes
            .get(&name)
            .and_then(|node| node.tickets.get(&ticket).copied())
        else {
            return;
        };
        let endpoint = self.store.profile(&name).and_then(|profile| {
            let Kind::WireGuard(wireguard) = &profile.kind;
            Some(wireguard.peers.get(at)?.endpoint.clone())
        });
        let Some(Endpoint::Name(domain, _)) = endpoint else {
            return;
        };
        let found = [dns::A, dns::AAAA]
            .into_iter()
            .find_map(|kind| dns::addresses(data, id, &domain, kind));
        if let Some(found) = found {
            self.engine.forget(ticket);
            if let Some(node) = self.nodes.get_mut(&name) {
                node.tickets.remove(&ticket);
            }
            let found = found.map_err(|error| error.to_string());
            self.found(&name, at, found);
        }
    }

    pub(super) fn found(&mut self, name: &Name, at: usize, found: Result<Vec<IpAddr>, String>) {
        let port = self.store.profile(name).and_then(|profile| {
            let Kind::WireGuard(wireguard) = &profile.kind;
            match &wireguard.peers.get(at)?.endpoint {
                Endpoint::Name(domain, port) => Some((domain.clone(), *port)),
                Endpoint::Address(_) => None,
            }
        });
        let (Some((domain, port)), Some(node)) = (port, self.nodes.get_mut(name)) else {
            return;
        };
        let usable = |address: &IpAddr| {
            !address.is_unspecified() && !address.is_multicast() && !address.is_loopback()
        };
        let address = match found {
            Ok(addresses) => addresses.into_iter().find(usable),
            Err(problem) => {
                node.problem = Some(format!("{domain}: {problem}"));
                None
            }
        };
        let Some(address) = address else {
            return;
        };
        let server = SocketAddr::new(address, port);
        if let Some(place) = node.servers.get_mut(at)
            && *place != Some(server)
        {
            *place = Some(server);
            node.problem = None;
            if let Some(id) = node.id.take() {
                self.engine.remove(id);
            }
            // The firewall has to know the server before the first packet goes there.
            if let Err(problem) = self.arrange() {
                self.log(&problem);
            }
            self.start_all();
        }
    }
}
