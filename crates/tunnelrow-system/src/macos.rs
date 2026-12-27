//! macOS: routes, an anchor of the packet filter, and the store with the DNS servers.

use crate::arrange::{Arrangement, Dns, Questions, SystemError};
use crate::command::{find, run, spawn};
use crate::firewall;
use crate::journal::Journal;
use crate::link::{Link, USUAL_MTU};
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::io::Write;
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use tunnelrow_core::engine::{NEAR4, NEAR6, ROUTER4};
use tunnelrow_core::plan::{Reason, Table, Way};

/// The rules of the system name every anchor under com.apple, so ours counts without a change to them.
const ANCHOR: &str = "com.apple/tunnelrow";
const STORE: &str = "State:/Network/Service/tunnelrow/DNS";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    /// It does not go away with our interface.
    stays: bool,
    arguments: Vec<String>,
}

impl Route {
    fn with(&self, verb: &str) -> Vec<String> {
        ["-n", verb]
            .map(str::to_owned)
            .into_iter()
            .chain(self.arguments.iter().cloned())
            .collect()
    }
}

fn act(arguments: &[String]) -> Result<String, SystemError> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    Ok(run("route", &arguments, None)?)
}

pub struct System {
    interface: String,
    journal: Journal,
    routes: BTreeSet<Route>,
    /// How the routes show in the list of the system, without those into our interface.
    listed: BTreeSet<String>,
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
    routes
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

    /// Makes the system look like this. The guard is first, so that nothing leaves in between.
    pub fn apply(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        if firewall::needed(arrangement) {
            self.guard(&firewall::pf(arrangement, &self.interface, link))?;
        }
        self.address(arrangement.mtu)?;
        self.route(arrangement, link)?;
        self.answer(arrangement.dns.as_ref())?;
        if !firewall::needed(arrangement) {
            clear_firewall(&mut self.journal)?;
        }
        Ok(())
    }

    fn guard(&mut self, rules: &str) -> Result<(), SystemError> {
        let file = |error| SystemError::File("the journal", error);
        let main = run("pfctl", &["-s", "rules"], None)?;
        let loaded = main
            .lines()
            .any(|line| line.starts_with("anchor \"com.apple/*\""));
        if !loaded && !main.trim().is_empty() {
            return Err(SystemError::Unable("the packet filter of this Mac has rules without the anchor com.apple/*, so nothing can be guarded".to_owned()));
        }
        self.journal
            .update(|changes| changes.firewall = true)
            .map_err(file)?;
        if !loaded {
            // The system loads its rules at the first use. This is the file it would load.
            run("pfctl", &["-f", "/etc/pf.conf"], None)?;
        }
        run("pfctl", &["-a", ANCHOR, "-f", "-"], Some(rules))?;
        if self.journal.changes.token.is_none() {
            let token = enable()?;
            self.journal
                .update(|changes| changes.token = Some(token))
                .map_err(file)?;
        }
        Ok(())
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
        let file = |error| SystemError::File("the journal", error);
        let wanted = self.wanted(arrangement, link);
        let journal = |routes: &mut dyn Iterator<Item = &Route>| {
            routes
                .filter(|route| route.stays)
                .map(|route| route.with("delete"))
                .collect::<Vec<_>>()
        };
        let both = journal(&mut wanted.union(&self.routes));
        self.journal
            .update(|changes| changes.routes = both)
            .map_err(file)?;
        let before = listed(&self.interface);
        for route in self.routes.difference(&wanted) {
            // It can be gone already, with the network it belonged to.
            let _ = act(&route.with("delete"));
        }
        for route in wanted.difference(&self.routes) {
            if act(&route.with("add"))?.contains("File exists") {
                act(&route.with("change"))?;
            }
        }
        self.routes = wanted;
        let after = listed(&self.interface);
        self.listed
            .extend(after.difference(&before).cloned().collect::<Vec<_>>());
        self.listed.retain(|line| after.contains(line));
        let left = journal(&mut self.routes.iter());
        self.journal
            .update(|changes| changes.routes = left)
            .map_err(file)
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

fn clear_firewall(journal: &mut Journal) -> Result<(), SystemError> {
    if !journal.changes.firewall {
        return Ok(());
    }
    run("pfctl", &["-a", ANCHOR, "-F", "all"], None)?;
    if let Some(token) = &journal.changes.token {
        // After a restart of the Mac the token means nothing any more.
        let _ = run("pfctl", &["-X", token], None);
    }
    let left = run("pfctl", &["-a", ANCHOR, "-s", "rules"], None)?;
    if !left.trim().is_empty() {
        return Err(SystemError::Unable(
            "rules of tunnelrow are still in the packet filter".to_owned(),
        ));
    }
    let clear = |changes: &mut crate::journal::Changes| {
        changes.firewall = false;
        changes.token = None;
    };
    journal
        .update(clear)
        .map_err(|error| SystemError::File("the journal", error))
}

/// Takes back what an earlier run left behind. `guard` keeps the firewall until a new one replaces it.
pub fn recover(mut journal: Journal, guard: bool) -> Result<Journal, SystemError> {
    for route in &journal.changes.routes {
        // It can be gone already, with the network it belonged to.
        let _ = act(route);
    }
    journal
        .update(|changes| changes.routes.clear())
        .map_err(|error| SystemError::File("the journal", error))?;
    if !guard {
        clear_firewall(&mut journal)?;
    }
    // The packet filter forgets everybody who switched it on when the Mac starts again. Without this it would stay off.
    let known = run("pfctl", &["-s", "References"], None).unwrap_or_default();
    let is_known = |token: &String| known.split_whitespace().any(|word| word == token);
    if !journal.changes.token.as_ref().is_some_and(is_known) {
        journal
            .update(|changes| changes.token = None)
            .map_err(|error| SystemError::File("the journal", error))?;
    }
    Ok(journal)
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
