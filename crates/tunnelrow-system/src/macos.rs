//! macOS: routes, an anchor of the packet filter, and the store with the DNS servers.

use crate::arrange::{Arrangement, Dns, Holds, Questions, SystemError};
use crate::command::{find, run, spawn};
use crate::firewall;
use crate::journal::Journal;
use crate::link::{Link, USUAL_MTU};
use crate::routes::act;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::io::{ErrorKind, Write};
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use tunnelrow_core::engine::{NEAR4, NEAR6, ROUTER4};
use tunnelrow_core::plan::{Reason, Table, Way};

/// The rules of the system name every anchor under com.apple, so ours counts without a change to them.
const ANCHOR: &str = "com.apple/tunnelrow";
const STORE: &str = "State:/Network/Service/tunnelrow/DNS";
/// Two marks that the system leaves to programs. Together they say which routes are ours, also without the journal.
const MARKS: [&str; 2] = ["-proto1", "-proto2"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    /// It does not go away with our interface.
    stays: bool,
    arguments: Vec<String>,
}

impl Route {
    fn with(&self, verb: &str) -> Vec<String> {
        let marks = MARKS.iter().filter(|_| self.stays && verb != "delete");
        ["-n", verb]
            .map(str::to_owned)
            .into_iter()
            .chain(self.arguments.iter().cloned())
            .chain(marks.map(|mark| (*mark).to_owned()))
            .collect()
    }
}

/// More of them take too long to make.
const MOST_ROUTES: usize = 50_000;

pub struct System {
    interface: String,
    journal: Journal,
    routes: BTreeSet<Route>,
    /// How the routes show in the list of the system, without those into our interface.
    listed: BTreeSet<String>,
    /// Our rules as the packet filter shows them.
    guard: Option<String>,
    /// Why the packet filter does not ask our rules for everything.
    passed: Option<String>,
    dns: Option<Dns>,
    /// Holds the DNS servers in the store. They leave it when this program ends, however it ends.
    store: Option<Child>,
}

fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

struct Found {
    name: String,
    mtu: Option<u16>,
    networks: Vec<IpNet>,
    address4: Option<IpAddr>,
}

/// Reads what ifconfig says about all interfaces.
fn interfaces(text: &str) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            let name = line.split(':').next().unwrap_or_default().to_owned();
            let mtu = line
                .rsplit_once(" mtu ")
                .and_then(|(_, mtu)| mtu.trim().parse().ok());
            found.push(Found {
                name,
                mtu,
                networks: Vec::new(),
                address4: None,
            });
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let after = |word: &str| {
            words
                .iter()
                .position(|other| *other == word)
                .and_then(|at| words.get(at + 1))
                .copied()
        };
        let network = match words.first().copied() {
            Some("inet") => after("inet").zip(after("netmask")).and_then(|(ip, mask)| {
                let mask = u32::from_str_radix(mask.strip_prefix("0x")?, 16).ok()?;
                IpNet::new(
                    IpAddr::V4(ip.parse().ok()?),
                    u8::try_from(mask.leading_ones()).ok()?,
                )
                .ok()
            }),
            Some("inet6") => after("inet6")
                .zip(after("prefixlen"))
                .and_then(|(ip, length)| {
                    let ip = ip.split('%').next().unwrap_or_default();
                    IpNet::new(IpAddr::V6(ip.parse().ok()?), length.parse().ok()?).ok()
                }),
            _ => None,
        };
        if let (Some(network), Some(last)) = (network, found.last_mut()) {
            if network.addr().is_ipv4() {
                last.address4.get_or_insert(network.addr());
            }
            last.networks.push(network.trunc());
        }
    }
    found
}

fn tunnel(name: &str) -> bool {
    ["utun", "ipsec", "ppp"]
        .iter()
        .any(|kind| name.starts_with(kind))
}

/// Whether the route for everything leads into our own interface. Without such a route the system answers with the half
/// of everything that we made ourselves, which is as it should be.
fn is_astray(route: &str, own: Option<&str>) -> bool {
    own.is_some()
        && field(route, "destination") == Some("default")
        && field(route, "interface") == own
}

/// What the network of this machine looks like now, apart from our own interface.
pub fn link(own: Option<&str>) -> Link {
    let default =
        |family| run("route", &["-n", "get", family, "default"], None).unwrap_or_default();
    let (four, six) = (default("-inet"), default("-inet6"));
    let gateway =
        |text: &str| field(text, "gateway").and_then(|ip| ip.split('%').next()?.parse().ok());
    let interface = [&four, &six]
        .into_iter()
        .find_map(|text| field(text, "interface"))
        .filter(|name| Some(*name) != own);
    let mut link = Link {
        interface: interface.map(str::to_owned),
        gateway4: gateway(&four),
        gateway6: field(&six, "interface")
            .filter(|name| !tunnel(name))
            .and_then(|_| gateway(&six)),
        mtu: USUAL_MTU,
        resolvers: resolvers(),
        astray: [&four, &six].iter().any(|text| is_astray(text, own)),
        ..Link::default()
    };
    for found in interfaces(&run("ifconfig", &["-a"], None).unwrap_or_default()) {
        if Some(found.name.as_str()) == own || found.name == "lo0" {
            continue;
        }
        if link.interface.as_ref() == Some(&found.name) {
            link.mtu = found.mtu.unwrap_or(USUAL_MTU);
            link.address4 = found.address4;
        }
        if tunnel(&found.name) {
            link.others.push(found.name);
        } else {
            link.networks.extend(found.networks);
        }
    }
    link.networks.sort_unstable();
    link.networks.dedup();
    link
}

/// The DNS servers of the network, which stay in the store under the service that brought them.
fn resolvers() -> Vec<IpAddr> {
    let global = run("scutil", &[], Some("show State:/Network/Global/IPv4\n")).unwrap_or_default();
    let service = field_of_store(&global, "PrimaryService").unwrap_or_default();
    let mut found = Vec::new();
    for place in ["Setup", "State"] {
        let text = run(
            "scutil",
            &[],
            Some(&format!("show {place}:/Network/Service/{service}/DNS\n")),
        )
        .unwrap_or_default();
        found = servers(&text);
        if !found.is_empty() {
            break;
        }
    }
    found
}

fn field_of_store(text: &str, name: &str) -> Option<String> {
    let line = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(name)?.trim().strip_prefix(':'))?;
    let value = line.trim();
    value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '-')
        .then(|| value.to_owned())
}

fn servers(text: &str) -> Vec<IpAddr> {
    let Some((_, list)) = text.split_once("ServerAddresses : <array> {") else {
        return Vec::new();
    };
    list.lines()
        .skip(1)
        .take_while(|line| !line.contains('}'))
        .filter_map(|line| line.split_once(" : ")?.1.trim().parse().ok())
        .filter(|address| !tunnelrow_core::engine::is_dns(*address))
        .collect()
}

fn halves(network: &IpNet) -> Vec<IpNet> {
    network
        .subnets(network.prefix_len() + 1)
        .map_or_default(Iterator::collect)
}

/// The routes that the table asks for. Without a gateway a route leads into our interface.
fn routes(table: &Table, link: &Link, six: bool) -> BTreeSet<(IpNet, Option<IpAddr>)> {
    let mut routes = BTreeSet::new();
    let usable = |network: &IpNet| six || network.addr().is_ipv4();
    for entry in table
        .entries()
        .iter()
        .filter(|entry| usable(&entry.network))
    {
        if entry.way != Way::Direct {
            // The default route stays as it is: it is how our own packets find their way out.
            let whole = entry.network.prefix_len() == 0;
            routes.extend(
                if whole {
                    halves(&entry.network)
                } else {
                    vec![entry.network]
                }
                .into_iter()
                .map(|network| (network, None)),
            );
            continue;
        }
        let inside = table
            .around(&entry.network)
            .is_some_and(|around| around.way != Way::Direct);
        let connected = link
            .networks
            .iter()
            .any(|network| network.contains(&entry.network));
        let gateway = if entry.network.addr().is_ipv6() {
            link.gateway6
        } else {
            link.gateway4
        };
        // What belongs to the link itself, such as multicast, has a route of the system.
        let ours = entry.reason != Reason::Local;
        if ours
            && inside
            && !connected
            && let Some(gateway) = gateway
        {
            routes.insert((entry.network, Some(gateway)));
        }
    }
    // A network that this machine is in has a route already. Two halves are longer than that one.
    for network in link.networks.iter().filter(|network| usable(network)) {
        let covering = table
            .entries()
            .iter()
            .filter(|entry| entry.network.contains(network));
        let decides = covering.max_by_key(|entry| entry.network.prefix_len());
        if decides.is_some_and(|entry| entry.way != Way::Direct) {
            routes.extend(halves(network).into_iter().map(|network| (network, None)));
        }
    }
    join(routes, &link.networks)
}

/// Two halves of a network that both lead into our interface need only one route, unless something else decides about
/// the whole of it.
fn join(
    routes: BTreeSet<(IpNet, Option<IpAddr>)>,
    connected: &[IpNet],
) -> BTreeSet<(IpNet, Option<IpAddr>)> {
    let (ours, others): (Vec<_>, Vec<_>) = routes
        .into_iter()
        .partition(|(_, gateway)| gateway.is_none());
    let mut ours: BTreeSet<IpNet> = ours.into_iter().map(|(network, _)| network).collect();
    let taken: BTreeSet<IpNet> = others
        .iter()
        .map(|(network, _)| *network)
        .chain(connected.iter().copied())
        .collect();
    // The default route has to stay the one of the network, so the largest that is made is a half of everything.
    for length in (2..=128).rev() {
        let these: Vec<IpNet> = ours
            .iter()
            .filter(|network| network.prefix_len() == length)
            .copied()
            .collect();
        for network in these {
            let Some(whole) = network.supernet().filter(|whole| !taken.contains(whole)) else {
                continue;
            };
            let parts = halves(&whole);
            if parts.iter().all(|part| ours.contains(part)) {
                for part in &parts {
                    ours.remove(part);
                }
                ours.insert(whole);
            }
        }
    }
    ours.into_iter()
        .map(|network| (network, None))
        .chain(others)
        .collect()
}

/// The routes of the system: where to, over what and which card.
fn listed(own: &str) -> BTreeSet<String> {
    run("netstat", &["-rn"], None)
        .unwrap_or_default()
        .lines()
        .map(|line| line.split_whitespace().take(4).collect::<Vec<_>>())
        .filter(|words| words.len() == 4 && words[3] != own)
        .map(|words| [words[0], words[1], words[3]].join(" "))
        .collect()
}

fn family(network: &IpNet) -> &'static str {
    if network.addr().is_ipv6() {
        "-inet6"
    } else {
        "-inet"
    }
}

impl System {
    pub fn new(interface: &str, journal: Journal) -> Self {
        Self {
            interface: interface.to_owned(),
            journal,
            routes: BTreeSet::new(),
            listed: BTreeSet::new(),
            guard: None,
            passed: None,
            dns: None,
            store: None,
        }
    }

    /// What is needed and not there.
    pub fn missing() -> Vec<&'static str> {
        ["route", "ifconfig", "netstat", "pfctl", "scutil"]
            .into_iter()
            .filter(|tool| find(tool).is_none())
            .collect()
    }

    fn address(&self, mtu: u16) -> Result<(), SystemError> {
        let (near, far, mtu_text) = (NEAR4.to_string(), ROUTER4.to_string(), mtu.to_string());
        run(
            "ifconfig",
            &[
                &self.interface,
                "inet",
                &near,
                &far,
                "netmask",
                "255.255.255.255",
                "mtu",
                &mtu_text,
                "up",
            ],
            None,
        )?;
        if mtu >= 1280 {
            run(
                "ifconfig",
                &[
                    &self.interface,
                    "inet6",
                    &NEAR6.to_string(),
                    "prefixlen",
                    "64",
                ],
                None,
            )?;
        }
        Ok(())
    }

    /// The interface is only known once there is one, and the guard does not wait for that.
    pub fn lead_into(&mut self, interface: &str) {
        interface.clone_into(&mut self.interface);
    }

    /// True while the packet filter holds something back.
    pub fn guards(&self) -> bool {
        self.guard.is_some()
    }

    /// Stops what may not leave, and nothing else. It comes before everything, also before the journal: whoever comes
    /// after us finds the packet filter itself.
    pub fn hold(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        self.passed = None;
        if !firewall::needed(arrangement) {
            return Ok(());
        }
        let place = reached(&main_rules()?);
        if place == Ok(Reached::Empty) {
            // The system loads its rules at the first use. This is the file it would load.
            run("pfctl", &["-f", "/etc/pf.conf"], None)?;
        }
        let is_new = anchored()?.trim().is_empty();
        let rules = firewall::pf(arrangement, &self.interface, link);
        // Without this it looks for better orders, which takes seconds for thousands of rules. Nothing works meanwhile.
        let load = ["-o", "none", "-a", ANCHOR, "-f", "-"];
        run("pfctl", &load, Some(&rules))?;
        self.guard = Some(anchored()?);
        if is_new {
            // Connections that another rule let through would go on without asking these.
            let _ = run("pfctl", &["-F", "states"], None);
        }
        let token = if is_enabled() && self.journal.changes.token.is_some() {
            self.journal.changes.token.clone()
        } else {
            Some(enable()?)
        };
        let loaded = (place == Ok(Reached::Empty)).then(main_rules).transpose()?;
        self.journal.update(|changes| {
            changes.firewall = true;
            changes.token = token;
            changes.loaded = loaded.or(changes.loaded.take());
        });
        // Our rules stop what they can. The rest is led into the VPN by routes, so those are made all the same.
        self.passed = place.err();
        Ok(())
    }

    /// Makes the system look like this. The guard is first, so that nothing leaves in between.
    pub fn apply(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        if self.wanted(arrangement, link).len() > MOST_ROUTES {
            return Err(SystemError::Unable(format!(
                "more than {MOST_ROUTES} networks at once"
            )));
        }
        self.hold(arrangement, link)?;
        self.address(arrangement.mtu)?;
        self.route(arrangement, link)?;
        self.answer(arrangement.dns.as_ref())?;
        if !firewall::needed(arrangement) {
            clear_firewall(&mut self.journal)?;
            self.guard = None;
        }
        if let Some(passed) = &self.passed {
            return Err(SystemError::Unable(passed.clone()));
        }
        self.journal
            .check()
            .map_err(|error| SystemError::File("the journal", error))
    }

    /// Every route that has to be there, as the arguments of the tool that adds or deletes it.
    fn wanted(&self, arrangement: &Arrangement, link: &Link) -> BTreeSet<Route> {
        let table = routes(&arrangement.table, link, arrangement.mtu >= 1280);
        let near = arrangement.dns.iter().flat_map(|dns| &dns.servers);
        let all = table
            .into_iter()
            .chain(near.map(|server| (IpNet::from(*server), None)));
        let mut wanted: BTreeSet<Route> = all
            .map(|(network, gateway)| {
                let mut arguments = vec![
                    family(&network).to_owned(),
                    "-net".to_owned(),
                    network.to_string(),
                ];
                match gateway {
                    Some(gateway) => arguments.push(gateway.to_string()),
                    None => arguments.extend(["-interface".to_owned(), self.interface.clone()]),
                }
                Route {
                    stays: gateway.is_some(),
                    arguments,
                }
            })
            .collect();
        let Some(card) = &link.interface else {
            return wanted;
        };
        for server in &arrangement.servers {
            let ip = server.address.ip();
            let network = IpNet::from(ip);
            let gateway = if ip.is_ipv6() {
                link.gateway6
            } else {
                link.gateway4
            };
            let connected = link.networks.iter().any(|near| near.contains(&network));
            if let Some(gateway) = gateway.filter(|_| !connected) {
                // Only sockets that are bound to the card see this one. All others keep to the table.
                let arguments = [
                    family(&network),
                    "-host",
                    &ip.to_string(),
                    &gateway.to_string(),
                    "-ifscope",
                    card,
                ];
                wanted.insert(Route {
                    stays: true,
                    arguments: arguments.map(str::to_owned).to_vec(),
                });
            }
        }
        wanted
    }

    fn route(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        let wanted = self.wanted(arrangement, link);
        let journal = |routes: &mut dyn Iterator<Item = &Route>| {
            routes
                .filter(|route| route.stays)
                .map(|route| route.with("delete"))
                .collect::<Vec<_>>()
        };
        let both = journal(&mut wanted.union(&self.routes));
        self.journal.update(|changes| changes.routes = both);
        let before = listed(&self.interface);
        for route in self.routes.difference(&wanted) {
            // It can be gone already, with the network it belonged to.
            let _ = act(&route.with("delete"));
        }
        for route in wanted.difference(&self.routes) {
            let failed = |error| SystemError::File("a route", error);
            match act(&route.with("add")) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    act(&route.with("change")).map_err(failed)?;
                }
                result => result.map_err(failed)?,
            }
        }
        self.routes = wanted;
        let after = listed(&self.interface);
        self.listed
            .extend(after.difference(&before).cloned().collect::<Vec<_>>());
        self.listed.retain(|line| after.contains(line));
        let left = journal(&mut self.routes.iter());
        self.journal.update(|changes| changes.routes = left);
        Ok(())
    }

    /// Whether all of it is still there, and nothing leads around it. The next arrangement puts back what is not.
    pub fn holds(&mut self) -> Holds {
        let Some(guard) = &self.guard else {
            return Holds::All;
        };
        if !is_enabled() || !anchored().is_ok_and(|now| now == *guard) {
            return Holds::Open;
        }
        match main_rules().map(|main| reached(&main)) {
            Ok(Ok(Reached::Yes)) if self.passed.is_none() => Holds::All,
            // The owner took the rule away that let traffic pass.
            Ok(Ok(Reached::Yes)) => Holds::Again,
            Ok(Err(why)) if self.passed == Some(why.clone()) => Holds::All,
            _ => Holds::Open,
        }
    }

    /// Takes back the routes over the network of this machine, so that the next arrangement makes them again. One that
    /// was made for an address that is gone can still be there, and does not work.
    pub fn renew(&mut self) {
        let over: Vec<Route> = self
            .routes
            .iter()
            .filter(|route| route.stays)
            .cloned()
            .collect();
        for route in over {
            let _ = act(&route.with("delete"));
            self.routes.remove(&route);
        }
        self.listed.clear();
    }

    /// False when routes of ours went away with an address of this machine, also when that is back since.
    pub fn complete(&mut self) -> bool {
        let now = listed(&self.interface);
        let complete = self.listed.is_subset(&now);
        if !complete {
            self.renew();
        }
        complete
    }

    fn answer(&mut self, dns: Option<&Dns>) -> Result<(), SystemError> {
        if self.dns.as_ref() == dns {
            return Ok(());
        }
        self.close_store();
        if let Some(dns) = dns {
            let servers: Vec<String> = dns.servers.iter().map(ToString::to_string).collect();
            let domains = match &dns.questions {
                Questions::All => "\"\"".to_owned(),
                Questions::Only(domains) => domains
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" "),
            };
            let text = format!(
                "d.init\nd.add ServerAddresses * {}\nd.add SupplementalMatchDomains * {domains}\nd.add SearchOrder # 1\nadd {STORE} temporary\nset {STORE}\n",
                servers.join(" ")
            );
            let failed = |error| SystemError::File("scutil", error);
            let path = find("scutil")
                .ok_or_else(|| SystemError::Unable("scutil is not there".to_owned()))?;
            let mut child = spawn(
                Command::new(path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null()),
            )
            .map_err(failed)?;
            if let Some(input) = child.stdin.as_mut() {
                input
                    .write_all(text.as_bytes())
                    .and_then(|()| input.flush())
                    .map_err(failed)?;
            }
            self.store = Some(child);
        }
        self.dns = dns.cloned();
        Ok(())
    }

    fn close_store(&mut self) {
        if let Some(mut child) = self.store.take() {
            drop(child.stdin.take());
            let _ = child.wait();
        }
    }

    /// True when questions about single domains can be sent to a VPN.
    pub fn splits_dns() -> bool {
        true
    }

    /// Puts everything back. `guard` leaves the firewall, for whoever comes after this.
    pub fn restore(mut self, guard: bool) -> Result<(), SystemError> {
        self.close_store();
        recover(self.journal, guard).map(drop)
    }
}

/// Switches the packet filter on and gives the token for our own use of it.
fn enable() -> Result<String, SystemError> {
    // The token is on the error output, which only comes back when the tool fails. A shell would be worse.
    let path = find("pfctl").ok_or_else(|| SystemError::Unable("pfctl is not there".to_owned()))?;
    let output = spawn(
        Command::new(path)
            .arg("-E")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .and_then(Child::wait_with_output)
    .map_err(|error| SystemError::File("pfctl", error))?;
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    let token = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("Token")?.trim().strip_prefix(':'));
    token
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| SystemError::Unable("the packet filter could not be switched on".to_owned()))
}

/// Everything in the packet filter but the content of anchors: rules, and what changes addresses.
fn main_rules() -> Result<String, SystemError> {
    let rules = run("pfctl", &["-s", "rules"], None)?;
    Ok(format!("{rules}\n{}", run("pfctl", &["-s", "nat"], None)?))
}

/// The rules of ours that are there.
fn anchored() -> Result<String, SystemError> {
    Ok(run("pfctl", &["-a", ANCHOR, "-s", "rules"], None)?)
}

/// True when rules of ours are there, whoever knows of them.
pub fn has_guard() -> bool {
    anchored().is_ok_and(|rules| !rules.trim().is_empty())
}

fn is_enabled() -> bool {
    run("pfctl", &["-s", "info"], None).is_ok_and(|text| text.contains("Status: Enabled"))
}

#[derive(Debug, PartialEq, Eq)]
enum Reached {
    Yes,
    /// Nothing is loaded at all.
    Empty,
}

/// Whether the packet filter asks our rules, before anything of the owner lets traffic pass. Rules of the owner are
/// never replaced.
fn reached(main: &str) -> Result<Reached, String> {
    if main.trim().is_empty() {
        return Ok(Reached::Empty);
    }
    let before = main
        .lines()
        .take_while(|line| !line.starts_with("anchor \"com.apple/*\""));
    let first = before.clone().find(|line| {
        line.starts_with("pass") && line.contains(" quick") && !line.contains(" on lo0")
    });
    if let Some(rule) = first {
        let rule = tunnelrow_core::text::shown(rule);
        return Err(format!(
            "a rule of the packet filter lets traffic pass before it can be stopped: {rule}"
        ));
    }
    if before.count() == main.lines().count() {
        return Err("the packet filter of this Mac has rules without the anchor com.apple/*, so nothing can be stopped".to_owned());
    }
    Ok(Reached::Yes)
}

fn clear_firewall(journal: &mut Journal) -> Result<(), SystemError> {
    if !journal.changes.firewall && !has_guard() {
        return Ok(());
    }
    run("pfctl", &["-a", ANCHOR, "-F", "all"], None)?;
    if let Some(token) = &journal.changes.token {
        // After a restart of the Mac the token means nothing any more.
        let _ = run("pfctl", &["-X", token], None);
    }
    if journal.changes.loaded.is_some()
        && journal.changes.loaded == main_rules().ok()
        && !is_enabled()
    {
        // It was empty before us, nobody changed it since, and nobody else uses it.
        for what in ["rules", "nat"] {
            run("pfctl", &["-F", what], None)?;
        }
    }
    journal.update(|changes| {
        changes.firewall = false;
        changes.loaded = None;
        changes.token = None;
    });
    Ok(())
}

/// The network of a line in the list of routes, which leaves out what the class of an address says.
fn listed_network(text: &str) -> Option<IpNet> {
    let text = text.split('%').next()?;
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    if address.contains(':') {
        return IpNet::new(address.parse().ok()?, length.unwrap_or(128)).ok();
    }
    let mut parts: Vec<u8> = Vec::new();
    for part in address.split('.') {
        parts.push(part.parse().ok()?);
    }
    let written = parts.len();
    let first = *parts.first().filter(|_| written <= 4)?;
    parts.resize(4, 0);
    let class = match first {
        _ if written == 4 => 32,
        ..128 => 8,
        128..192 => 16,
        _ => 24,
    };
    let address: [u8; 4] = parts.try_into().ok()?;
    IpNet::new(address.into(), length.unwrap_or(class)).ok()
}

/// The arguments that take back each route in the list of the system with both our marks.
fn marked(list: &str) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    for line in list.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [to, gateway, flags, card, ..] = words[..] else {
            continue;
        };
        if !(flags.starts_with('U') && flags.contains('1') && flags.contains('2')) {
            continue;
        }
        let Some(network) = listed_network(to) else {
            continue;
        };
        let mut arguments = vec!["-n", "delete", family(&network)];
        let name = if network.prefix_len() == network.max_prefix_len() {
            arguments.push("-host");
            network.addr().to_string()
        } else {
            arguments.push("-net");
            network.to_string()
        };
        arguments.extend([name.as_str(), gateway]);
        // Only seen by sockets that are bound to the card.
        if flags.contains('I') {
            arguments.extend(["-ifscope", card]);
        }
        found.push(arguments.into_iter().map(str::to_owned).collect());
    }
    found
}

fn our_routes() -> Vec<Vec<String>> {
    marked(&run("netstat", &["-rn"], None).unwrap_or_default())
}

fn names_us() -> bool {
    run("scutil", &[], Some(&format!("show {STORE}\n")))
        .is_ok_and(|text| text.contains("ServerAddresses"))
}

/// Our DNS servers are in a store that forgets them when the service ends.
pub fn is_asked() -> bool {
    false
}

/// What is still changed in the system, whatever the journal says. Empty when the machine is as it was.
pub fn left() -> Vec<String> {
    let mut left = Vec::new();
    match anchored() {
        Ok(rules) if rules.trim().is_empty() => {}
        Ok(_) => left.push(format!(
            "rules of the packet filter in {ANCHOR}, which stop traffic"
        )),
        Err(error) => left.push(format!(
            "maybe rules of the packet filter in {ANCHOR}: {error}"
        )),
    }
    if !our_routes().is_empty() {
        left.push("routes (those with the flags 1 and 2 in netstat -rn)".to_owned());
    }
    if names_us() {
        left.push(format!(
            "DNS servers in the store of the system, at {STORE}"
        ));
    }
    left
}

/// Takes back what an earlier run left behind, whether the journal names it or not. `guard` keeps the firewall until a
/// new one replaces it. One thing that fails does not stop the rest.
pub fn recover(mut journal: Journal, guard: bool) -> Result<Journal, SystemError> {
    let known = std::mem::take(&mut journal.changes.routes);
    for route in known.iter().chain(&our_routes()) {
        // It can be gone already, with the network it belonged to.
        let _ = act(route);
    }
    if names_us() {
        let _ = run("scutil", &[], Some(&format!("remove {STORE}\n")));
    }
    let mut first = Ok(());
    if !guard {
        first = clear_firewall(&mut journal);
        let left = left();
        if left.is_empty() {
            // Then it does not matter any more what went wrong on the way.
            first = journal
                .clear()
                .map_err(|error| SystemError::File("the journal", error));
        } else if first.is_ok() {
            first = Err(SystemError::Left(left));
        }
    }
    // The packet filter forgets everybody who switched it on when the Mac starts again. Without this it would stay off.
    let known = run("pfctl", &["-s", "References"], None).unwrap_or_default();
    let is_known = |token: &String| known.split_whitespace().any(|word| word == token);
    if !journal.changes.token.as_ref().is_some_and(is_known) {
        journal.update(|changes| changes.token = None);
    }
    first.map(|()| journal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::Offer;
    use tunnelrow_core::settings::{Rule, Settings, Target, What};

    #[test]
    fn reads_interfaces() {
        let text = "lo0: flags=8049<UP> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tether aa:bb\n\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xe\n\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255\nutun3: flags=8051<UP> mtu 1380\n\tinet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff\n";
        let found = interfaces(text);
        assert_eq!(
            found
                .iter()
                .map(|found| found.name.as_str())
                .collect::<Vec<_>>(),
            ["lo0", "en0", "utun3"]
        );
        assert_eq!(found[1].mtu, Some(1500));
        assert_eq!(
            found[1].networks,
            [
                "fe80::/64".parse::<IpNet>().unwrap(),
                "192.168.1.0/24".parse().unwrap()
            ]
        );
    }

    #[test]
    fn our_own_half_of_everything_is_not_astray() {
        let own = Some("utun4");
        let half = "   route to: ::\ndestination: ::\n       mask: 8000::\n  interface: utun4\n      flags: <UP,DONE,STATIC>\n";
        assert!(!is_astray(half, own));
        let whole = "   route to: default\ndestination: default\n       mask: default\n  interface: utun4\n";
        assert!(is_astray(whole, own) && !is_astray(whole, Some("en0")) && !is_astray(whole, None));
    }

    #[test]
    fn knows_its_own_routes_without_the_journal() {
        let list = "Internet:\nDestination  Gateway  Flags  Netif Expire\ndefault 10.77.0.1 UGScg feth0\n10.9/16 10.77.0.1 UGSc12 feth0\n172.16 10.77.0.1 UGSc12 feth0\n203.0.113.1 10.77.0.1 UGHSI12 feth0\n10.8/16 10.77.0.1 UGSc1 feth0\n2001:db8::/32 fe80::1%en0 UGSc12 en0\n";
        let found: Vec<String> = marked(list).iter().map(|words| words.join(" ")).collect();
        assert_eq!(
            found,
            [
                "-n delete -inet -net 10.9.0.0/16 10.77.0.1",
                "-n delete -inet -net 172.16.0.0/16 10.77.0.1",
                "-n delete -inet -host 203.0.113.1 10.77.0.1 -ifscope feth0",
                "-n delete -inet6 -net 2001:db8::/32 fe80::1%en0"
            ]
        );
    }

    #[test]
    fn neighbours_need_one_route_and_nothing_else_changes() {
        let net = |text: &str| text.parse::<IpNet>().unwrap();
        let gateway = Some("192.168.1.1".parse().unwrap());
        let ours = [
            "1.0.0.0/8",
            "2.0.0.0/8",
            "3.0.0.0/8",
            "10.9.1.0/25",
            "10.9.1.128/25",
            "20.0.0.0/9",
            "20.128.0.0/9",
            "0.0.0.0/1",
            "128.0.0.0/1",
        ];
        let mut routes: BTreeSet<_> = ours.iter().map(|text| (net(text), None)).collect();
        routes.insert((net("20.0.0.0/8"), gateway));
        let joined = join(routes, &[net("10.9.1.0/24")]);
        let left: Vec<String> = joined
            .iter()
            .filter(|(_, gateway)| gateway.is_none())
            .map(|(network, _)| network.to_string())
            .collect();
        // A network that this machine is in, or that goes another way, keeps its halves.
        assert_eq!(
            left,
            [
                "0.0.0.0/1",
                "1.0.0.0/8",
                "2.0.0.0/7",
                "10.9.1.0/25",
                "10.9.1.128/25",
                "20.0.0.0/9",
                "20.128.0.0/9",
                "128.0.0.0/1"
            ]
        );
    }

    #[test]
    fn never_takes_the_place_of_rules_that_are_there() {
        let usual = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n\nnat-anchor \"com.apple/*\" all\n";
        assert_eq!(reached(usual), Ok(Reached::Yes));
        assert_eq!(reached("\n\n"), Ok(Reached::Empty));
        assert_eq!(
            reached(&format!(
                "pass quick on lo0 all\nblock drop quick from any to 192.0.2.1\n{usual}"
            )),
            Ok(Reached::Yes)
        );
        assert_eq!(
            reached(&format!("{usual}pass out quick all\n")),
            Ok(Reached::Yes)
        );
        for bad in [
            "\nnat on feth0 from 172.30.0.0/16 to any -> (feth0)\n",
            "block drop all\n",
            &format!("pass out quick all flags S/SA keep state\n{usual}"),
        ] {
            assert!(reached(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_the_store() {
        let text = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : 198.18.53.53\n  }\n}\n";
        assert_eq!(servers(text), ["192.168.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            field_of_store(
                "<dictionary> {\n  PrimaryService : AB-12\n}\n",
                "PrimaryService"
            )
            .as_deref(),
            Some("AB-12")
        );
        assert_eq!(
            field_of_store("  PrimaryService : a/b\n", "PrimaryService"),
            None
        );
    }

    fn table(rules: &[(&str, Target)], networks: &[&str], local: &[IpNet]) -> Table {
        let offer = Offer {
            networks: networks.iter().map(|text| text.parse().unwrap()).collect(),
            ..Offer::default()
        };
        let name = "vpn".parse().unwrap();
        let rules = rules
            .iter()
            .map(|(network, to)| Rule {
                what: What::Networks(vec![network.parse().unwrap()]),
                to: to.clone(),
                guard: None,
            })
            .collect();
        plan(
            &Settings {
                rules,
                ..Settings::default()
            },
            &[Active {
                name: &name,
                offer: &offer,
                lost: false,
                on: true,
            }],
            local,
        )
    }

    #[test]
    fn the_default_route_stays_and_exceptions_get_their_own() {
        let local = vec!["192.168.1.0/24".parse().unwrap()];
        let link = Link {
            gateway4: Some("192.168.1.1".parse().unwrap()),
            networks: local.clone(),
            ..Link::default()
        };
        let found = routes(
            &table(&[("1.1.1.1/32", Target::Direct)], &["0.0.0.0/0"], &local),
            &link,
            false,
        );
        let found: Vec<String> = found
            .iter()
            .map(|(network, gateway)| format!("{network} {gateway:?}"))
            .collect();
        assert_eq!(
            found,
            [
                "0.0.0.0/1 None",
                "1.1.1.1/32 Some(192.168.1.1)",
                "128.0.0.0/1 None"
            ]
        );
    }

    #[test]
    fn a_network_that_we_are_in_can_still_go_through_a_vpn() {
        let local = vec!["10.9.1.0/24".parse().unwrap()];
        let link = Link {
            networks: local.clone(),
            ..Link::default()
        };
        let found = routes(&table(&[], &["10.9.0.0/16"], &local), &link, false);
        let found: Vec<String> = found
            .iter()
            .map(|(network, _)| network.to_string())
            .collect();
        assert_eq!(found, ["10.9.0.0/16", "10.9.1.0/25", "10.9.1.128/25"]);
    }
}
