//! The VPNs that run: starting them, stopping them, and finding their servers.

use super::apart::Beginning;
use super::drivers::Speaker;
use super::{
    AGAIN, Arc, AtomicBool, DNS_PORT, Duration, Endpoint, Id, Instant, IpAddr, Ipsec, LOOKUP_LIFE,
    Lookup, Name, Node, Order, Service, SocketAddr, Store, dns, socket, threads,
};
use tunnelrow_core::adapter::Adapter;
use tunnelrow_core::control::Warning;
use tunnelrow_core::kind::Protocol;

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
        // All say goodbye before the first is gone, because some do so through another.
        for name in &gone {
            self.close(name);
        }
        for name in gone {
            self.stop(&name);
        }
        for (name, via) in wanted {
            let ended = self.store.ended(&name).cloned();
            self.nodes
                .entry(name)
                .or_insert_with(|| Node::new(via, ended));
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
        self.sweep();
    }

    /// Forgets what the router took away together with the VPN that it ran through.
    pub(super) fn sweep(&mut self) {
        let engine = &self.engine;
        for node in self.nodes.values_mut() {
            if node.id.is_none_or(|id| engine.mtu(id).is_none()) {
                node.id = None;
                node.apart = None;
                node.stream = None;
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
                started |= self
                    .nodes
                    .get(&name)
                    .is_some_and(|node| node.id.is_none() && !node.ended)
                    && self.start(&name);
            }
        }
    }

    /// Starts a VPN when everything that it needs is known. True when it runs.
    pub(super) fn start(&mut self, name: &Name) -> bool {
        let Some(profile) = self.store.profile(name).cloned() else {
            return false;
        };
        let endpoints = profile.kind.servers();
        let Some(node) = self.nodes.get_mut(name) else {
            return false;
        };
        if node.servers.len() != endpoints.len() {
            node.servers = vec![None; endpoints.len()];
        }
        for (place, (endpoint, _)) in node.servers.iter_mut().zip(&endpoints) {
            if let Endpoint::Address(address) = endpoint {
                *place = Some(*address);
            }
        }
        let via = node.via.clone();
        let alternatives = profile.kind.has_alternatives();
        let missing = node
            .servers
            .iter()
            .filter(|server| server.is_none())
            .count();
        if missing > 0 && !(alternatives && missing < node.servers.len()) {
            self.look_up(name);
            return false;
        }
        let node_servers = node.servers.clone();
        let servers: Vec<SocketAddr> = node_servers.iter().flatten().copied().collect();
        let outer = match &via {
            Some(via) => match self.nodes.get(via).and_then(|node| node.id) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        let started = match self.speaker(name, &profile.kind, &servers) {
            Ok(Speaker::Adapter(adapter)) => self.connect(name, &servers, outer, adapter),
            Ok(Speaker::Driver(driver)) => self.launch(name, driver.as_ref(), profile, servers),
            Ok(Speaker::Apart { secrets }) => {
                if let Some(node) = self.nodes.get_mut(name) {
                    let is_ipsec = matches!(profile.kind, super::Kind::L2tp(_));
                    let server = servers.first().filter(|_| is_ipsec);
                    node.ipsec = server.map(|server| Ipsec {
                        server: (via.clone(), server.ip()),
                        alone: false,
                        beside: false,
                        warned: node.ipsec.as_ref().is_some_and(|before| before.warned),
                    });
                }
                self.look_beside();
                let ipsec = self.nodes.get(name).and_then(|node| node.ipsec.as_ref());
                let protocols = endpoints.iter().map(|(_, protocol)| *protocol);
                let servers = node_servers.into_iter().zip(protocols);
                let servers: Vec<(SocketAddr, Protocol)> = servers
                    .filter_map(|(server, protocol)| Some((server?, protocol)))
                    .collect();
                let beginning = Beginning {
                    alone: ipsec.is_some_and(|ipsec| ipsec.alone),
                    known: self.store.known(name),
                    outer: self.engine.outer(outer, self.link.mtu),
                    local: servers
                        .first()
                        .and_then(|(server, _)| self.local(*server, via.as_ref())),
                    profile,
                    secrets,
                    servers,
                };
                self.part(name, beginning, outer)
            }
            Err(problem) => Err(problem),
        };
        match started {
            Ok(()) => {
                if let Err(problem) = self.arrange() {
                    self.log(&problem);
                }
                // A driver behind it goes on. Its connections are from before.
                for node in self.nodes.values_mut() {
                    if node.via.as_ref() == Some(name)
                        && let Some(running) = node.running.as_mut()
                    {
                        running.renew();
                    }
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

    /// Looks whether another program speaks `IPsec` now, and tells ours whether they may use the usual port.
    pub(super) fn look_beside(&mut self) {
        let now = Instant::now();
        self.neighbours = now;
        let mut ours: Vec<_> = self
            .nodes
            .iter_mut()
            .filter(|(_, node)| !node.ended)
            .filter_map(|(name, node)| Some((name, &node.apart, node.ipsec.as_mut()?)))
            .collect();
        if ours.is_empty() {
            return;
        }
        let taken = socket::is_ipsec_taken();
        if taken {
            self.neighbour = Some(now);
        }
        let is_free = is_free(self.neighbour.map(|last| now.duration_since(last)));
        let had: Vec<_> = ours
            .iter()
            .map(|(.., ipsec)| (ipsec.server.clone(), ipsec.alone))
            .collect();
        for ((name, apart, ipsec), alone) in ours.iter_mut().zip(share(is_free, &had)) {
            ipsec.beside = taken;
            if taken && !ipsec.warned {
                ipsec.warned = true;
                threads::log(&format!(
                    "{name}: {}",
                    crate::print::words(&Warning::Beside)
                ));
            }
            if std::mem::replace(&mut ipsec.alone, alone) != alone
                && let Some(apart) = apart
            {
                apart.order(Order::Alone(alone));
            }
        }
    }

    pub(super) fn connect(
        &mut self,
        name: &Name,
        servers: &[SocketAddr],
        via: Option<Id>,
        adapter: Box<dyn Adapter>,
    ) -> Result<(), String> {
        let interface = match (&via, &self.link.interface) {
            (None, None) => return Err("this machine has no network".to_owned()),
            (_, interface) => interface.clone().unwrap_or_default(),
        };
        let offer = self.store.offer(name).cloned().unwrap_or_default();
        let id = self
            .engine
            .add(adapter, offer, via, self.link.mtu)
            .map_err(|error| error.to_string())?;
        let Some(node) = self.nodes.get_mut(name) else {
            return Ok(());
        };
        node.let_go();
        node.id = Some(id);
        node.problem = None;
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
        let Some(endpoints) = self
            .store
            .profile(name)
            .map(|profile| profile.kind.servers())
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
        for (at, (endpoint, _)) in endpoints.iter().enumerate() {
            let Endpoint::Name(domain, _) = endpoint else {
                continue;
            };
            let same = |(other, _): &(Endpoint, _)| matches!(other, Endpoint::Name(other, _) if other == domain);
            if endpoints[..at].iter().any(same) {
                continue;
            }
            let Some(via) = &via else {
                let way = self.way(None);
                threads::look_up(
                    Lookup {
                        vpn: name.clone(),
                        peer: at,
                        domain: domain.clone(),
                        way,
                    },
                    &self.events,
                );
                continue;
            };
            let Some(outer) = self.nodes.get(via).and_then(|node| node.id) else {
                continue;
            };
            let Some(offer) = self.store.offer(via) else {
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
        let endpoint = self
            .store
            .profile(&name)
            .and_then(|profile| Some(profile.kind.servers().into_iter().nth(at)?.0));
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
        let endpoints = self
            .store
            .profile(name)
            .map(|profile| profile.kind.servers());
        let endpoints = endpoints.unwrap_or_default();
        let (Some((Endpoint::Name(domain, _), _)), Some(node)) =
            (endpoints.get(at), self.nodes.get_mut(name))
        else {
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
        let Some(address) = address.filter(|_| node.running.is_none()) else {
            return;
        };
        // Every port of one name is on one address, also when the name has several.
        let (mut changed, mut is_first) = (false, true);
        for (place, (endpoint, _)) in node.servers.iter_mut().zip(&endpoints) {
            if let Endpoint::Name(other, port) = endpoint
                && other == domain
            {
                let server = Some(SocketAddr::new(address, *port));
                if *place != server {
                    changed = true;
                    is_first &= place.replace(SocketAddr::new(address, *port)).is_none();
                }
            }
        }
        if changed {
            node.problem = None;
            if is_first && node.id.is_some() {
                // It runs with another one of its servers already.
                return;
            }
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

/// Whether the usual port is ours after another program was seen this long ago. One that starts again is gone in one
/// look and back in the next.
fn is_free(gone: Option<Duration>) -> bool {
    gone.is_none_or(|gone| gone > AGAIN * 2)
}

/// Who may use the usual port: nobody beside another program, and otherwise one for each server. It stays with the one
/// that had it.
fn share<T: PartialEq>(is_free: bool, ours: &[(T, bool)]) -> Vec<bool> {
    let first = |server: &T| {
        let mut same = ours.iter().enumerate().filter(|(_, one)| one.0 == *server);
        same.clone()
            .find(|(_, one)| one.1)
            .or_else(|| same.next())
            .map(|(place, _)| place)
    };
    let places = ours.iter().enumerate();
    places
        .map(|(place, one)| is_free && first(&one.0) == Some(place))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_at_a_time_has_the_usual_port_of_a_server() {
        let [here, there]: [IpAddr; 2] = [[192, 0, 2, 1], [192, 0, 2, 2]].map(IpAddr::from);
        let ours = [(here, false), (here, true), (there, false), (there, false)];
        assert_eq!(share(true, &ours), [false, true, true, false]);
        assert_eq!(share(false, &ours), [false; 4]);
    }

    #[test]
    fn another_program_that_starts_again_keeps_the_usual_port() {
        assert!(is_free(None));
        let look = AGAIN + super::super::LOOK;
        assert!(![Duration::ZERO, look].map(Some).into_iter().any(is_free));
        assert!(is_free(Some(look * 2)));
    }
}
