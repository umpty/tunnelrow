//! Linux: a routing table of our own, nftables, and systemd-resolved or `/etc/resolv.conf`.

use crate::arrange::{Arrangement, Dns, Questions, SystemError};
use crate::command::{find, run};
use crate::firewall::{self, MARK, TABLE};
use crate::journal::{Journal, Resolv};
use crate::link::{Link, USUAL_MTU};
use ipnet::IpNet;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use tunnelrow_core::engine::{NEAR4, NEAR6};
use tunnelrow_core::kind::Protocol;
use tunnelrow_core::plan::Way;

/// After the rules of Tailscale, which end at 5270, and before the main table.
const SERVERS: &str = "5280";
const OURS: &str = "5290";
const RESOLV: &str = "/etc/resolv.conf";
const FAMILIES: [&str; 2] = ["-4", "-6"];

pub struct System {
    interface: String,
    journal: Journal,
    routes: BTreeSet<String>,
    /// The table of the firewall as the system shows it right after it was made.
    guard: Option<String>,
    rules: BTreeSet<Vec<String>>,
    dns: Option<Dns>,
}

fn json(arguments: &[&str]) -> Vec<Value> {
    let text = run("ip", arguments, None).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

/// The owner can have switched IPv6 off, for the whole machine or for new interfaces.
fn has_six(interface: &str) -> bool {
    let off = format!("/proc/sys/net/ipv6/conf/{interface}/disable_ipv6");
    fs::read_to_string(off).is_ok_and(|off| off.trim() == "0")
}

/// More of them take too long to make.
const MOST_ROUTES: usize = 50_000;

/// What the network of this machine looks like now, apart from our own interface.
pub fn link(own: Option<&str>) -> Link {
    let default = |family| {
        let routes = json(&["-j", family, "route", "show", "table", "main", "default"]);
        let metric = |route: &Value| route.get("metric").and_then(Value::as_u64).unwrap_or(0);
        routes
            .into_iter()
            .filter(|route| text(route, "dev") != own)
            .min_by_key(metric)
    };
    let astray = own.is_some()
        && FAMILIES.iter().any(|family| {
            let routes = json(&["-j", family, "route", "show", "table", "main", "default"]);
            routes.iter().any(|route| text(route, "dev") == own)
        });
    let (four, six) = (default("-4"), default("-6"));
    let gateway = |route: &Option<Value>| text(route.as_ref()?, "gateway")?.parse().ok();
    let interface = [&four, &six]
        .into_iter()
        .flatten()
        .find_map(|route| text(route, "dev"))
        .map(str::to_owned);
    let mut link = Link {
        gateway4: gateway(&four),
        gateway6: gateway(&six),
        mtu: USUAL_MTU,
        resolvers: resolvers(),
        interface,
        astray,
        ..Link::default()
    };
    for found in json(&["-j", "-d", "address", "show"]) {
        let name = text(&found, "ifname").unwrap_or_default();
        if Some(name) == own || name == "lo" {
            continue;
        }
        if link.interface.as_deref() == Some(name) {
            let mtu = found
                .get("mtu")
                .and_then(Value::as_u64)
                .and_then(|mtu| u16::try_from(mtu).ok());
            link.mtu = mtu.unwrap_or(USUAL_MTU);
        }
        let kind = found.pointer("/linkinfo/info_kind").and_then(Value::as_str);
        if matches!(kind, Some("tun" | "wireguard")) {
            link.others.push(name.to_owned());
            continue;
        }
        for address in found
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let ip = text(address, "local").and_then(|ip| ip.parse::<IpAddr>().ok());
            let length = address
                .get("prefixlen")
                .and_then(Value::as_u64)
                .and_then(|length| u8::try_from(length).ok());
            if let (Some(ip), Some(length)) = (ip, length)
                && let Ok(network) = IpNet::new(ip, length)
            {
                if ip.is_ipv4() && link.interface.as_deref() == Some(name) {
                    link.address4.get_or_insert(ip);
                }
                link.networks.push(network.trunc());
            }
        }
    }
    link.networks.sort_unstable();
    link.networks.dedup();
    link
}

fn resolvers() -> Vec<IpAddr> {
    // Behind systemd-resolved the usual file only names its own address.
    let files = ["/run/systemd/resolve/resolv.conf", RESOLV];
    let mut found: Vec<IpAddr> = files
        .iter()
        .filter_map(|file| fs::read_to_string(file).ok())
        .flat_map(|text| named(&text))
        .collect();
    let mut seen = BTreeSet::new();
    found.retain(|server| seen.insert(*server));
    found
}

fn named(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().parse().ok())
        .filter(|address: &IpAddr| {
            !tunnelrow_core::engine::is_dns(*address) && !address.is_loopback()
        })
        .collect()
}

fn resolved() -> bool {
    Path::new("/run/systemd/resolve/stub-resolv.conf").exists() && find("resolvectl").is_some()
}

/// True when programs that read the usual file do not come to systemd-resolved by that.
fn file_counts() -> bool {
    !resolved()
        || !fs::canonicalize(RESOLV).is_ok_and(|path| path.starts_with("/run/systemd/resolve"))
            && !fs::read_to_string(RESOLV).is_ok_and(|text| {
                text.lines().any(|line| {
                    line.trim()
                        .strip_prefix("nameserver")
                        .is_some_and(|address| {
                            ["127.0.0.53", "127.0.0.54"].contains(&address.trim())
                        })
                })
            })
}

/// The routes in our table. A network that goes directly is thrown back to the other tables.
fn routes(arrangement: &Arrangement, interface: &str, six: bool) -> BTreeSet<String> {
    let table = &arrangement.table;
    let mut routes = BTreeSet::new();
    for entry in table.entries() {
        if entry.network.addr().is_ipv6() && !six {
            continue;
        }
        let around = table.around(&entry.network).map(|around| &around.way);
        if entry.way != Way::Direct {
            routes.insert(format!("{} dev {interface}", entry.network));
        } else if around.is_some_and(|around| *around != Way::Direct) {
            routes.insert(format!("throw {}", entry.network));
        }
    }
    routes
}

fn rules(arrangement: &Arrangement, six: bool) -> BTreeSet<Vec<String>> {
    let mut rules = BTreeSet::new();
    let mut add = |family: &str, rule: &[&str]| {
        rules.insert(
            [&[family], rule]
                .concat()
                .iter()
                .map(|part| (*part).to_owned())
                .collect(),
        );
    };
    let mark = MARK.to_string();
    for family in FAMILIES.iter().take(if six { 2 } else { 1 }) {
        add(
            family,
            &["pref", SERVERS, "fwmark", &mark, "lookup", "main"],
        );
        add(family, &["pref", OURS, "lookup", OURS]);
    }
    // The check for a source that cannot be asks for the way back without the mark. Kernels differ in whether they
    // exchange the ports for that question.
    for server in &arrangement.servers {
        let family = FAMILIES[usize::from(server.address.is_ipv6())];
        if !six && server.address.is_ipv6() {
            continue;
        }
        let (ip, port) = (
            server.address.ip().to_string(),
            server.address.port().to_string(),
        );
        let to = ["pref", SERVERS, "to", &ip, "ipproto"];
        let protocol = match server.protocol {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
            Protocol::Esp => {
                add(family, &[&to[..], &["esp", "lookup", "main"]].concat());
                continue;
            }
        };
        for end in ["sport", "dport"] {
            let rest = [protocol, end, &port, "lookup", "main"];
            add(family, &[&to[..], &rest].concat());
        }
    }
    rules
}

impl System {
    pub fn new(interface: &str, journal: Journal) -> Self {
        Self {
            interface: interface.to_owned(),
            journal,
            routes: BTreeSet::new(),
            guard: None,
            rules: BTreeSet::new(),
            dns: None,
        }
    }

    /// What is needed and not there.
    pub fn missing() -> Vec<&'static str> {
        ["ip", "nft"]
            .into_iter()
            .filter(|tool| find(tool).is_none())
            .collect()
    }

    fn address(&self, mtu: u16) -> Result<(), SystemError> {
        run(
            "ip",
            &[
                "link",
                "set",
                "dev",
                &self.interface,
                "mtu",
                &mtu.to_string(),
                "up",
            ],
            None,
        )?;
        run(
            "ip",
            &[
                "address",
                "replace",
                &format!("{NEAR4}/24"),
                "dev",
                &self.interface,
            ],
            None,
        )?;
        if has_six(&self.interface) && mtu >= 1280 {
            run(
                "ip",
                &[
                    "-6",
                    "address",
                    "replace",
                    &format!("{NEAR6}/64"),
                    "dev",
                    &self.interface,
                    "nodad",
                ],
                None,
            )?;
        }
        Ok(())
    }

    /// Makes the system look like this. The guard is first, so that nothing leaves in between.
    pub fn apply(&mut self, arrangement: &Arrangement, _: &Link) -> Result<(), SystemError> {
        let file = |error| SystemError::File("the journal", error);
        if arrangement.table.entries().len() > MOST_ROUTES {
            return Err(SystemError::Unable(format!(
                "more than {MOST_ROUTES} networks at once"
            )));
        }
        self.journal
            .update(|changes| changes.firewall = true)
            .map_err(file)?;
        if firewall::needed(arrangement) {
            run(
                "nft",
                &["-f", "-"],
                Some(&firewall::nft(arrangement, &self.interface)),
            )?;
            self.guard = listed();
        }
        self.address(arrangement.mtu)?;
        let six = has_six(&self.interface) && arrangement.mtu >= 1280;
        let wanted = routes(arrangement, &self.interface, six);
        let mut batch = String::new();
        for route in wanted.iter().filter(|route| !self.routes.contains(*route)) {
            let _ = writeln!(batch, "route replace {route} table {OURS}");
        }
        for route in self.routes.iter().filter(|route| !wanted.contains(*route)) {
            // One that changed between "throw" and ours was replaced already.
            let network = |route: &str| {
                route
                    .trim_start_matches("throw ")
                    .split(' ')
                    .next()
                    .unwrap_or("")
                    .to_owned()
            };
            if !wanted.iter().any(|other| network(other) == network(route)) {
                let _ = writeln!(batch, "route delete {} table {OURS}", network(route));
            }
        }
        if !batch.is_empty() {
            run("ip", &["-batch", "-"], Some(&batch))?;
        }
        self.routes = wanted;
        self.point(&rules(arrangement, six))?;
        self.answer(arrangement.dns.as_ref())?;
        if !firewall::needed(arrangement) {
            self.guard = None;
            clear_firewall()?;
        }
        Ok(())
    }

    fn point(&mut self, wanted: &BTreeSet<Vec<String>>) -> Result<(), SystemError> {
        let act = |action: &str, rule: &[String]| {
            let mut arguments = vec![rule[0].as_str(), "rule", action];
            arguments.extend(rule[1..].iter().map(String::as_str));
            run("ip", &arguments, None)
        };
        let both = wanted.union(&self.rules).cloned().collect();
        self.journal
            .update(|changes| changes.rules = both)
            .map_err(|error| SystemError::File("the journal", error))?;
        // Each is remembered at once, so that a second try after a failure does not add it twice.
        for rule in wanted.difference(&self.rules).cloned().collect::<Vec<_>>() {
            // One that is there already would be a second one.
            let _ = act("delete", &rule);
            act("add", &rule)?;
            self.rules.insert(rule);
        }
        for rule in self.rules.difference(wanted).cloned().collect::<Vec<_>>() {
            let _ = act("delete", &rule);
            self.rules.remove(&rule);
        }
        let left = self.rules.iter().cloned().collect();
        self.journal
            .update(|changes| changes.rules = left)
            .map_err(|error| SystemError::File("the journal", error))
    }

    fn answer(&mut self, dns: Option<&Dns>) -> Result<(), SystemError> {
        if self.dns.as_ref() == dns && self.holds_resolv() {
            return Ok(());
        }
        if resolved() {
            match dns {
                None => drop(run("resolvectl", &["revert", &self.interface], None)?),
                Some(dns) => {
                    let servers: Vec<String> =
                        dns.servers.iter().map(ToString::to_string).collect();
                    let mut arguments = vec!["dns", self.interface.as_str()];
                    arguments.extend(servers.iter().map(String::as_str));
                    run("resolvectl", &arguments, None)?;
                    let domains: Vec<String> = match &dns.questions {
                        Questions::All => vec!["~.".to_owned()],
                        Questions::Only(domains) => {
                            domains.iter().map(ToString::to_string).collect()
                        }
                    };
                    let mut arguments = vec!["domain", self.interface.as_str()];
                    arguments.extend(domains.iter().map(String::as_str));
                    run("resolvectl", &arguments, None)?;
                    let all = if dns.questions == Questions::All {
                        "yes"
                    } else {
                        "no"
                    };
                    run("resolvectl", &["default-route", &self.interface, all], None)?;
                }
            }
        }
        if self.journal.changes.resolv.is_some() || file_counts() {
            match dns.filter(|dns| dns.questions == Questions::All) {
                Some(dns) => self.take_resolv(dns)?,
                None => give_back_resolv(&mut self.journal)?,
            }
        }
        self.dns = dns.cloned();
        Ok(())
    }

    /// False when another program wrote its own DNS servers over ours, as one for a new network does.
    fn holds_resolv(&self) -> bool {
        let ours = self
            .journal
            .changes
            .resolv
            .as_ref()
            .map(|resolv| &resolv.ours);
        ours.is_none_or(|ours| fs::read_to_string(RESOLV).is_ok_and(|now| now == *ours))
    }

    /// Writes into the file itself: it can be a link, or the one file that a container has.
    fn take_resolv(&mut self, dns: &Dns) -> Result<(), SystemError> {
        let file = |error| SystemError::File(RESOLV, error);
        give_back_resolv(&mut self.journal)?;
        let before = fs::read_to_string(RESOLV).map_err(file)?;
        let mut ours = String::from("# made by tunnelrow, which puts the earlier text back\n");
        for server in &dns.servers {
            let _ = writeln!(ours, "nameserver {server}");
        }
        for line in before
            .lines()
            .filter(|line| line.starts_with("search") || line.starts_with("options"))
        {
            let _ = writeln!(ours, "{line}");
        }
        let change = Resolv {
            before,
            ours: ours.clone(),
        };
        self.journal
            .update(|changes| changes.resolv = Some(change))
            .map_err(|error| SystemError::File("the journal", error))?;
        fs::write(RESOLV, ours).map_err(file)
    }

    /// True when questions about single domains can be sent to a VPN.
    pub fn splits_dns() -> bool {
        resolved()
    }

    /// False when another program took something of it away. The next arrangement puts it back.
    pub fn holds(&mut self) -> bool {
        let holds = self.guard.is_none() || self.guard == listed();
        let rules = FAMILIES
            .iter()
            .filter(|family| self.rules.iter().any(|rule| rule[0] == **family))
            .all(|family| {
                json(&["-j", family, "rule", "show"]).iter().any(|rule| {
                    rule.get("priority")
                        .and_then(Value::as_u64)
                        .is_some_and(|pref| pref.to_string() == OURS)
                })
            });
        if !rules {
            self.rules.clear();
        }
        holds && rules && self.holds_resolv()
    }

    /// The rules and routes name no address of this machine.
    #[expect(clippy::unused_self, reason = "other systems have something to do")]
    pub fn renew(&mut self) {}

    /// Our routes lead only into our interface, so they stay while that is there.
    #[expect(
        clippy::unused_self,
        reason = "other systems have something to look at"
    )]
    pub fn complete(&mut self) -> bool {
        true
    }

    /// Puts everything back. `guard` leaves the firewall, for whoever comes after this.
    pub fn restore(self, guard: bool) -> Result<(), SystemError> {
        if resolved() && self.dns.is_some() {
            // Goes away with the interface as well.
            let _ = run("resolvectl", &["revert", &self.interface], None);
        }
        recover(self.journal, guard).map(drop)
    }
}

/// The table of the firewall as it is now.
fn listed() -> Option<String> {
    run(
        "nft",
        &["--stateless", "list", "table", "inet", TABLE],
        None,
    )
    .ok()
}

/// True when a firewall of ours is there, whoever knows of it.
pub fn has_guard() -> bool {
    listed().is_some()
}

fn clear_firewall() -> Result<(), SystemError> {
    if find("nft").is_some() {
        run(
            "nft",
            &["-f", "-"],
            Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n")),
        )?;
    }
    Ok(())
}

fn give_back_resolv(journal: &mut Journal) -> Result<(), SystemError> {
    let Some(resolv) = &journal.changes.resolv else {
        return Ok(());
    };
    // Another program wrote its own servers since. Those are newer than what we remember.
    if fs::read_to_string(RESOLV).is_ok_and(|now| now == resolv.ours) {
        fs::write(RESOLV, &resolv.before).map_err(|error| SystemError::File(RESOLV, error))?;
    }
    journal
        .update(|changes| changes.resolv = None)
        .map_err(|error| SystemError::File("the journal", error))
}

/// Takes back what an earlier run left behind. `guard` keeps the firewall until a new one replaces it.
pub fn recover(mut journal: Journal, guard: bool) -> Result<Journal, SystemError> {
    let mut first = give_back_resolv(&mut journal);
    // Only rules that are known to be ours: another program can use the same place.
    let rules = std::mem::take(&mut journal.changes.rules);
    for rule in &rules {
        let mut arguments = vec![rule[0].as_str(), "rule", "delete"];
        arguments.extend(rule[1..].iter().map(String::as_str));
        // Until there is none left: a crash can leave more than one.
        while run("ip", &arguments, None).is_ok() {}
    }
    if !rules.is_empty() {
        for family in FAMILIES {
            let _ = run("ip", &[family, "route", "flush", "table", OURS], None);
        }
        let left = FAMILIES.iter().any(|family| {
            json(&["-j", family, "rule", "show"])
                .iter()
                .any(|rule| text(rule, "table") == Some(OURS))
        });
        if left && first.is_ok() {
            first = Err(SystemError::Unable(
                "routing rules of tunnelrow could not be removed".to_owned(),
            ));
        }
    }
    let saved = journal
        .save()
        .map_err(|error| SystemError::File("the journal", error));
    first = first.and(saved);
    if !guard {
        clear_firewall()?;
        journal
            .update(|changes| changes.firewall = false)
            .map_err(|error| SystemError::File("the journal", error))?;
    }
    first.map(|()| journal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_servers_of_the_dns() {
        let text = "# x\nnameserver 192.168.1.1\nnameserver 127.0.0.53\n nameserver fe80::1%2\nnameserver 198.18.53.53\nsearch home\n";
        assert_eq!(named(text), ["192.168.1.1".parse::<IpAddr>().unwrap()]);
    }
}
