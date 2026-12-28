//! Linux: a routing table of our own, nftables, and systemd-resolved or `/etc/resolv.conf`.

use crate::arrange::{Arrangement, Dns, Holds, Questions, SystemError};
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
/// The first line of our own text for that file.
const HEAD: &str = "# made by tunnelrow, which puts the earlier text back\n";
/// Before each line of the earlier text, which our own carries with it. So it is never lost before ours is.
const KEPT: &str = "#| ";
const FAMILIES: [&str; 2] = ["-4", "-6"];
/// Said about our rules and routes when they are made. systemd-networkd takes away all others that it does not know,
/// whenever it starts.
const KEEP: &str = "kernel";

pub struct System {
    interface: String,
    journal: Journal,
    routes: BTreeSet<String>,
    /// The table of the firewall as the system shows it right after it was made.
    guard: Option<String>,
    guards: bool,
    rules: BTreeSet<Vec<String>>,
    /// What was asked for, and whether systemd-resolved was there to hear it.
    dns: Option<(Option<Dns>, bool)>,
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

/// Whether the system checks senders strictly. The highest value of the two counts.
fn is_strict(interface: &str) -> bool {
    let read = |name: &str| {
        let file = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        let text = fs::read_to_string(file).ok()?;
        text.trim().parse::<u8>().ok()
    };
    read("all").max(read(interface)) == Some(1)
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
        strict: interface.as_deref().is_some_and(is_strict),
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
    // When the machine starts, the file it leads to can come after us.
    if fs::read_link(RESOLV).is_ok_and(|to| to.to_string_lossy().contains("systemd/resolve")) {
        return false;
    }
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
///
/// So is the gateway of IPv4 itself when the system checks senders strictly. It otherwise takes a question of the
/// gateway about who has our address for a false one, stays silent, and is soon not reached any more.
/// The firewall still stops what programs send to it.
fn routes(arrangement: &Arrangement, interface: &str, six: bool, link: &Link) -> BTreeSet<String> {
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
    if let Some((gateway, _)) = link.router_in(table) {
        let network = IpNet::from(gateway);
        routes.remove(&format!("{network} dev {interface}"));
        routes.insert(format!("throw {network}"));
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
        // By number, because a small system has no list of the names.
        let protocol = match server.protocol {
            Protocol::Udp => "17",
            Protocol::Tcp => "6",
            Protocol::Esp => {
                add(family, &[&to[..], &["50", "lookup", "main"]].concat());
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
            guards: false,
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

    /// The interface is only known once there is one, and the guard does not wait for that.
    pub fn lead_into(&mut self, interface: &str) {
        interface.clone_into(&mut self.interface);
    }

    /// True while the firewall holds something back.
    pub fn guards(&self) -> bool {
        self.guards
    }

    /// Stops what may not leave, and nothing else. It comes before everything, also before the journal: whoever comes
    /// after us finds the firewall itself.
    pub fn hold(&mut self, arrangement: &Arrangement, _: &Link) -> Result<(), SystemError> {
        if !firewall::needed(arrangement) {
            return Ok(());
        }
        run(
            "nft",
            &["-f", "-"],
            Some(&firewall::nft(arrangement, &self.interface)),
        )?;
        self.guards = true;
        self.guard = Some(listed()?);
        self.journal.update(|changes| changes.firewall = true);
        Ok(())
    }

    /// Makes the system look like this. The guard is first, so that nothing leaves in between.
    pub fn apply(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        if arrangement.table.entries().len() > MOST_ROUTES {
            return Err(SystemError::Unable(format!(
                "more than {MOST_ROUTES} networks at once"
            )));
        }
        self.hold(arrangement, link)?;
        self.lead(arrangement, link)?;
        self.answer(arrangement.dns.as_ref())?;
        if !firewall::needed(arrangement) {
            self.guard = None;
            clear_firewall()?;
            self.guards = false;
            self.journal.update(|changes| changes.firewall = false);
        }
        self.journal
            .check()
            .map_err(|error| SystemError::File("the journal", error))
    }

    fn lead(&mut self, arrangement: &Arrangement, link: &Link) -> Result<(), SystemError> {
        self.address(arrangement.mtu)?;
        let six = has_six(&self.interface) && arrangement.mtu >= 1280;
        let wanted = routes(arrangement, &self.interface, six, link);
        let mut batch = String::new();
        for route in wanted.iter().filter(|route| !self.routes.contains(*route)) {
            let _ = writeln!(batch, "route replace {route} table {OURS} proto {KEEP}");
        }
        // One that changed between "throw" and ours was replaced already.
        let network = |route: &str| -> String {
            let words = route.trim_start_matches("throw ").split(' ');
            words.take(1).collect()
        };
        let stay: BTreeSet<String> = wanted.iter().map(|route| network(route)).collect();
        for route in self.routes.iter().filter(|route| !wanted.contains(*route)) {
            let network = network(route);
            if !stay.contains(&network) {
                let _ = writeln!(batch, "route delete {network} table {OURS}");
            }
        }
        if !batch.is_empty() {
            run("ip", &["-batch", "-"], Some(&batch))?;
        }
        self.routes = wanted;
        self.point(&rules(arrangement, six))
    }

    fn point(&mut self, wanted: &BTreeSet<Vec<String>>) -> Result<(), SystemError> {
        let act = |action: &str, rule: &[String]| {
            let mut arguments = vec![rule[0].as_str(), "rule", action];
            arguments.extend(rule[1..].iter().map(String::as_str));
            run("ip", &arguments, None)
        };
        let both = wanted.union(&self.rules).cloned().collect();
        self.journal.update(|changes| changes.rules = both);
        // Each is remembered at once, so that a second try after a failure does not add it twice.
        for rule in wanted.difference(&self.rules).cloned().collect::<Vec<_>>() {
            // One that is there already would be a second one.
            let _ = act("delete", &rule);
            let mut kept = rule.clone();
            kept.extend(["protocol", KEEP].map(str::to_owned));
            act("add", &kept)?;
            self.rules.insert(rule);
        }
        for rule in self.rules.difference(wanted).cloned().collect::<Vec<_>>() {
            let _ = act("delete", &rule);
            self.rules.remove(&rule);
        }
        let left = self.rules.iter().cloned().collect();
        self.journal.update(|changes| changes.rules = left);
        Ok(())
    }

    fn answer(&mut self, dns: Option<&Dns>) -> Result<(), SystemError> {
        let resolved = resolved();
        let asked = Some((dns.cloned(), resolved));
        if self.dns == asked && self.holds_resolv() {
            return Ok(());
        }
        if resolved {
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
        if is_ours() || file_counts() {
            match dns.filter(|dns| dns.questions == Questions::All) {
                Some(dns) => self.take_resolv(dns)?,
                None => give_back_resolv(&mut self.journal)?,
            }
        }
        self.dns = asked;
        Ok(())
    }

    /// False when another program wrote its own DNS servers over ours, as one for a new network does.
    fn holds_resolv(&self) -> bool {
        match &self.journal.changes.resolv {
            Some(resolv) => fs::read_to_string(RESOLV).is_ok_and(|now| now == resolv.ours),
            None => !is_ours(),
        }
    }

    fn take_resolv(&mut self, dns: &Dns) -> Result<(), SystemError> {
        let file = |error| SystemError::File(RESOLV, error);
        let now = fs::read_to_string(RESOLV).map_err(file)?;
        let before = earlier(&now, self.journal.changes.resolv.as_ref());
        let ours = ours(dns, before.as_deref());
        // Without the earlier text there is nothing to remember. Ours is never taken for it.
        let change = before.map(|before| Resolv {
            before,
            ours: ours.clone(),
        });
        self.journal.update(|changes| changes.resolv = change);
        overwrite(&ours).map_err(|error| {
            let _ = overwrite(&now);
            file(error)
        })
    }

    /// True when questions about single domains can be sent to a VPN.
    pub fn splits_dns() -> bool {
        resolved()
    }

    /// Whether all of it is still there. The next arrangement puts back what is not.
    pub fn holds(&mut self) -> Holds {
        if self.guard.is_some() && self.guard != listed().ok() {
            return Holds::Open;
        }
        let leads = FAMILIES
            .iter()
            .filter(|family| self.rules.iter().any(|rule| rule[0] == **family))
            .all(|family| {
                json(&["-j", family, "rule", "show"]).iter().any(|rule| {
                    rule.get("priority")
                        .and_then(Value::as_u64)
                        .is_some_and(|pref| pref.to_string() == OURS)
                })
            });
        if !leads {
            self.rules.clear();
            return Holds::Unled;
        }
        let heard = self
            .dns
            .as_ref()
            .is_none_or(|(_, then)| *then == resolved());
        if heard && self.holds_resolv() {
            Holds::All
        } else {
            Holds::Again
        }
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
fn listed() -> Result<String, SystemError> {
    Ok(run(
        "nft",
        &["--stateless", "list", "table", "inet", TABLE],
        None,
    )?)
}

/// True when a firewall of ours is there, whoever knows of it.
pub fn has_guard() -> bool {
    listed().is_ok()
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

/// Our own text for the file with the DNS servers. The earlier text goes with it as remarks.
fn ours(dns: &Dns, before: Option<&str>) -> String {
    let mut ours = String::from(HEAD);
    for server in &dns.servers {
        let _ = writeln!(ours, "nameserver {server}");
    }
    let Some(before) = before else {
        return ours;
    };
    for line in before
        .lines()
        .filter(|line| line.starts_with("search") || line.starts_with("options"))
    {
        let _ = writeln!(ours, "{line}");
    }
    // Also tells whether the last line had an end.
    for line in before.split('\n') {
        let _ = writeln!(ours, "{KEPT}{line}");
    }
    ours
}

/// A line that sends questions to us, whoever wrote it.
fn names_us(line: &str) -> bool {
    line.trim()
        .strip_prefix("nameserver")
        .and_then(|address| address.trim().parse().ok())
        .is_some_and(tunnelrow_core::engine::is_dns)
}

/// Whether this is our text, or somebody else's with ours in it. Programs save this file and put it back later, and
/// write lines of their own above or below.
fn has_ours(text: &str) -> bool {
    text.lines()
        .any(|line| line == HEAD.trim_end() || names_us(line))
}

/// The text of the owner: what is there now when nothing of ours is in it. Otherwise what ours or the journal remembers,
/// after the lines that others added since.
fn earlier(now: &str, resolv: Option<&Resolv>) -> Option<String> {
    if !has_ours(now) {
        return Some(now.to_owned());
    }
    let kept: Vec<&str> = now
        .split('\n')
        .filter_map(|line| line.strip_prefix(KEPT))
        .collect();
    let before = if kept.is_empty() {
        resolv
            .map(|resolv| resolv.before.clone())
            .filter(|before| !has_ours(before))
    } else {
        Some(kept.join("\n"))
    };
    let known: BTreeSet<&str> = before.iter().flat_map(|before| before.lines()).collect();
    let added: Vec<&str> = now
        .lines()
        .filter(|line| *line != HEAD.trim_end() && !line.starts_with(KEPT) && !names_us(line))
        .filter(|line| !known.contains(line))
        .collect();
    let answers = added
        .iter()
        .any(|line| line.trim_start().starts_with("nameserver"));
    if before.is_none() && !answers {
        return None;
    }
    let added = added.iter().map(|line| format!("{line}\n"));
    Some(added.chain(before).collect())
}

/// Also when it holds letters that are none. The files of systemd-resolved are left to that.
fn is_ours() -> bool {
    let theirs = fs::canonicalize(RESOLV).is_ok_and(|path| path.starts_with("/run/systemd"));
    !theirs && fs::read(RESOLV).is_ok_and(|now| has_ours(&String::from_utf8_lossy(&now)))
}

/// True when questions still go to us, which has to be only while a VPN wants them.
pub fn is_asked() -> bool {
    is_ours()
}

/// Writes into the file itself: it can be a link, or the one file that a container has. A disk without room can always
/// take a shorter text this way.
fn overwrite(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = fs::File::options().write(true).open(RESOLV)?;
    file.write_all(text.as_bytes())?;
    file.set_len(text.len() as u64)?;
    file.sync_all()
}

fn give_back_resolv(journal: &mut Journal) -> Result<(), SystemError> {
    // When it is not ours, another program wrote its own servers since. Those are newer than what we remember.
    if let Ok(now) = fs::read_to_string(RESOLV)
        && is_ours()
        && let Some(before) = earlier(&now, journal.changes.resolv.as_ref())
    {
        overwrite(&before).map_err(|error| SystemError::File(RESOLV, error))?;
    }
    journal.update(|changes| changes.resolv = None);
    Ok(())
}

/// Rules for routing that can only be ours, as the tool shows them: our own table, or the way to a server in exactly
/// the words that we use.
fn is_our_rule(rule: &str) -> bool {
    let Some((pref, rest)) = rule.split_once(':') else {
        return false;
    };
    let rest = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    if pref == OURS {
        return rest == format!("from all lookup {OURS}");
    }
    let Some(way) = rest
        .strip_prefix("from all ")
        .and_then(|rest| rest.strip_suffix(" lookup main"))
        .filter(|_| pref == SERVERS)
    else {
        return false;
    };
    let words: Vec<&str> = way.split(' ').collect();
    let protocol = |name: &str| ["udp", "tcp", "ipproto-17", "ipproto-6"].contains(&name);
    let end = |name: &str| ["sport", "dport"].contains(&name);
    match words[..] {
        ["fwmark", mark] => mark == format!("{MARK:#x}"),
        ["to", _, "ipproto", name] => ["esp", "ipproto-50"].contains(&name),
        ["to", _, "ipproto", name, port, _] => protocol(name) && end(port),
        _ => false,
    }
}

/// The arguments that take back each rule of ours that is there, whoever knows of it.
fn our_rules() -> Vec<Vec<String>> {
    let mut found = Vec::new();
    for family in FAMILIES {
        let rules = run("ip", &[family, "rule", "show"], None).unwrap_or_default();
        for rule in rules.lines().filter(|rule| is_our_rule(rule)) {
            let Some((pref, rest)) = rule.split_once(':') else {
                continue;
            };
            let words = [family, "rule", "delete", "pref", pref];
            found.push(
                words
                    .into_iter()
                    .chain(rest.split_whitespace())
                    .map(str::to_owned)
                    .collect(),
            );
        }
    }
    found
}

/// Routes of ours that do not go away with the interface.
fn our_throws(family: &str) -> bool {
    run(
        "ip",
        &[family, "route", "show", "table", OURS, "type", "throw"],
        None,
    )
    .is_ok_and(|routes| !routes.trim().is_empty())
}

/// What is still changed in the system, whatever the journal says. Empty when the machine is as it was.
pub fn left() -> Vec<String> {
    let mut left = Vec::new();
    match run("nft", &["list", "tables", "inet"], None) {
        Ok(tables)
            if tables
                .lines()
                .any(|line| line.trim() == format!("table inet {TABLE}")) =>
        {
            left.push(format!(
                "the table inet {TABLE} of nftables, which stops traffic"
            ));
        }
        Ok(_) => {}
        Err(error) => left.push(format!("maybe the table inet {TABLE} of nftables: {error}")),
    }
    if !our_rules().is_empty() {
        left.push(format!("rules for routing (ip rule, {SERVERS} and {OURS})"));
    }
    if FAMILIES.iter().any(|family| our_throws(family)) {
        left.push(format!("routes in the table {OURS}"));
    }
    if is_ours() {
        left.push(format!(
            "{RESOLV}, which names tunnelrow as DNS server. Its earlier text is lost, so write the DNS server of your network into it"
        ));
    }
    left
}

/// Takes back what an earlier run left behind, whether the journal names it or not. `guard` keeps the firewall until a
/// new one replaces it. One thing that fails does not stop the rest.
pub fn recover(mut journal: Journal, guard: bool) -> Result<Journal, SystemError> {
    let mut first = give_back_resolv(&mut journal);
    let known = std::mem::take(&mut journal.changes.rules);
    let known = known.iter().map(|rule| {
        let mut arguments = vec![rule[0].clone(), "rule".to_owned(), "delete".to_owned()];
        arguments.extend_from_slice(&rule[1..]);
        arguments
    });
    for rule in known.chain(our_rules()) {
        let arguments: Vec<&str> = rule.iter().map(String::as_str).collect();
        // Until there is none left: a crash can leave more than one.
        while run("ip", &arguments, None).is_ok() {}
    }
    for family in FAMILIES {
        if our_throws(family) {
            let _ = run(
                "ip",
                &[family, "route", "flush", "table", OURS, "type", "throw"],
                None,
            );
        }
    }
    if guard {
        journal.update(|_| {});
    } else {
        first = first.and(clear_firewall());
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
    first.map(|()| journal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_text_is_never_ours() {
        let dns = Dns {
            servers: vec!["198.18.53.53".parse().unwrap()],
            questions: Questions::All,
        };
        for text in [
            "",
            "nameserver 9.9.9.9",
            "# x\n\nsearch home\nnameserver 9.9.9.9\n",
        ] {
            let first = ours(&dns, Some(text));
            assert_eq!(earlier(&first, None).as_deref(), Some(text));
            // As when the journal is lost while ours is there.
            let again = ours(&dns, earlier(&first, None).as_deref());
            assert_eq!(again, first);
        }
        let first = ours(&dns, Some("nameserver 9.9.9.9\n"));
        for (text, expected) in [
            // Another program writes above, below or between our lines.
            (
                format!("# x\nnameserver 7.7.7.7\n{first}"),
                Some("# x\nnameserver 7.7.7.7\nnameserver 9.9.9.9\n"),
            ),
            (
                first.replace("53.53\n", "53.53\nnameserver 7.7.7.7\n"),
                Some("nameserver 7.7.7.7\nnameserver 9.9.9.9\n"),
            ),
            // Without our remarks.
            (
                "search home\nnameserver 198.18.53.53\nnameserver 7.7.7.7\n".to_owned(),
                Some("search home\nnameserver 7.7.7.7\n"),
            ),
            ("search home\nnameserver 198.18.53.53\n".to_owned(), None),
        ] {
            assert!(has_ours(&text));
            assert_eq!(earlier(&text, None).as_deref(), expected, "{text}");
        }
        let old = format!("{HEAD}nameserver 198.18.53.53\n");
        let resolv = |before: &str| Resolv {
            before: before.to_owned(),
            ours: old.clone(),
        };
        assert_eq!(
            earlier(&old, Some(&resolv("nameserver 1.1.1.1"))).as_deref(),
            Some("nameserver 1.1.1.1")
        );
        assert_eq!(earlier(&old, Some(&resolv(&old))), None);
        assert_eq!(earlier(&old, None), None);
    }

    #[test]
    fn the_router_only_stays_out_when_senders_are_checked_strictly() {
        let name = "work".parse().unwrap();
        let offer = tunnelrow_core::profile::Offer {
            networks: vec!["192.168.0.0/16".parse().unwrap()],
            ..tunnelrow_core::profile::Offer::default()
        };
        let work = tunnelrow_core::plan::Active {
            name: &name,
            offer: &offer,
            lost: false,
            on: true,
        };
        let arrangement = Arrangement {
            table: tunnelrow_core::plan::plan(
                &tunnelrow_core::settings::Settings::default(),
                &[work],
                &[],
            ),
            ..Arrangement::default()
        };
        let mut link = Link {
            gateway4: "192.168.7.1".parse().ok(),
            ..Link::default()
        };
        let throw = "throw 192.168.7.1/32";
        assert!(!routes(&arrangement, "t0", true, &link).contains(throw));
        link.strict = true;
        assert!(routes(&arrangement, "t0", true, &link).contains(throw));
    }

    #[test]
    fn knows_its_own_rules() {
        for (rule, is) in [
            ("5290:\tfrom all lookup 5290", true),
            ("5290:\tfrom 192.0.2.77 lookup main", false),
            ("5280:\tfrom all fwmark 0x7472 lookup main", true),
            ("5280:\tfrom all fwmark 0x1 lookup main", false),
            (
                "5280:\tfrom all to 203.0.113.1 ipproto udp dport 51820 lookup main",
                true,
            ),
            // As a system without a list of names shows them.
            (
                "5280:\tfrom all to 203.0.113.1 ipproto ipproto-17 dport 51820 lookup main",
                true,
            ),
            (
                "5280:\tfrom all to 203.0.113.1 ipproto ipproto-50 lookup main",
                true,
            ),
            (
                "5280:\tfrom all to 203.0.113.1 ipproto icmp lookup main",
                false,
            ),
            ("5280:\tfrom all to 203.0.113.1 lookup main", false),
            ("100:\tfrom all lookup 5290", false),
        ] {
            assert_eq!(is_our_rule(rule), is, "{rule}");
        }
    }

    #[test]
    fn reads_the_servers_of_the_dns() {
        let text = "# x\nnameserver 192.168.1.1\nnameserver 127.0.0.53\n nameserver fe80::1%2\nnameserver 198.18.53.53\nsearch home\n";
        assert_eq!(named(text), ["192.168.1.1".parse::<IpAddr>().unwrap()]);
    }
}
