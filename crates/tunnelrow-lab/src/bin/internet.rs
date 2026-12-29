//! Is the internet for a Mac: `internet <interface> [<file for a client of OpenVPN>]`. Or writes a key of the tests: `internet key public 1`. Reads orders from standard input, and writes every pair of
//! addresses that it sees for the first time since the last `clear`.
//!
//! `internet gate <address:port>` is only the server of an SSL VPN, on every system.

use std::io::{self, BufRead, Write};
use tunnelrow_lab::gate::{Gate, Manner};

fn say(text: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{text}").and_then(|()| out.flush());
}

fn introduce(gate: &Gate) {
    let fingerprint = gate.fingerprint.lock().map(|text| text.clone());
    say(&format!("fingerprint {}", fingerprint.unwrap_or_default()));
}

/// One order for the gate, and what it says to it.
fn obey(gate: &Gate, order: &str) {
    if order == "gate" {
        say(&gate.tale());
    } else if !gate.obey(order) {
        say("unknown order");
    } else if order == "certificate" {
        introduce(gate);
    }
}

fn gate(place: &str) -> io::Result<()> {
    let place = place.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    let (gate, _) = Gate::open_at(Manner::default(), place)?;
    introduce(&gate);
    for order in io::stdin().lock().lines() {
        obey(&gate, &order?);
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [first, place] = &arguments[..]
        && first == "gate"
    {
        return gate(place);
    }
    #[cfg(target_os = "macos")]
    return mac::main();
    #[cfg(not(target_os = "macos"))]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{introduce, say};
    use std::collections::BTreeSet;
    use std::io::{self, BufRead};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc::{Receiver, channel};
    use tunnelrow_core::packet::{self, Kind, Parsed};
    use tunnelrow_lab::card::Card;
    use tunnelrow_lab::gate::{Gate, Manner};
    use tunnelrow_lab::world::{Setup, World, keys};

    const ROUTER: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const ROUTER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xfe);
    const HEAD: usize = 14;

    /// Answers for every address that somebody asks for, as a hostile network can.
    fn neighbour(frame: &[u8]) -> Option<Vec<u8>> {
        let from = frame.get(6..12)?;
        let mut answer = [from, &ROUTER, &frame[12..14]].concat();
        match frame[12..14] {
            [8, 6] if frame.get(20..22)? == [0, 1] => {
                let (asker, target) = (frame.get(28..32)?, frame.get(38..42)?);
                // A machine that asks whether its own address is free.
                if asker == [0; 4] || asker == target {
                    return None;
                }
                answer.extend(&frame[14..20]);
                answer.extend([0, 2]);
                answer.extend(ROUTER);
                answer.extend(target);
                answer.extend(&frame[22..32]);
                Some(answer)
            }
            [0x86, 0xdd] if *frame.get(20)? == packet::ICMP6 && *frame.get(54)? == 135 => {
                let target: [u8; 16] = frame.get(62..78)?.try_into().ok()?;
                let asker: [u8; 16] = frame.get(22..38)?.try_into().ok()?;
                if Ipv6Addr::from(target) != ROUTER6 {
                    return None;
                }
                answer.extend(packet::advertise(ROUTER6, asker.into(), ROUTER)?);
                Some(answer)
            }
            _ => None,
        }
    }

    fn orders() -> Receiver<String> {
        let (sender, receiver) = channel();
        std::thread::spawn(move || {
            for line in io::stdin().lock().lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        receiver
    }

    /// The name that a question for a DNS server is about, and the port it came from, which tells programs apart.
    fn asked(bytes: &[u8], parsed: &Parsed) -> String {
        let Some(Kind::Ports(port, 53)) = packet::kind(bytes, parsed) else {
            return String::new();
        };
        packet::datagram_data(bytes, parsed)
            .and_then(tunnelrow_core::dns::question)
            .map_or_default(|name| format!(" {name} from {port}"))
    }

    fn obey(world: &mut World, gate: &Gate, seen: &mut BTreeSet<String>, order: &str) {
        match order.split_whitespace().collect::<Vec<_>>()[..] {
            ["off", server] => world.power(server, false),
            ["on", server] => world.power(server, true),
            ["old"] => world.grows_old(),
            // Which names were looked up out here, since the last time.
            ["asked"] => {
                for (name, server, _) in world.asked.drain(..) {
                    say(&format!("asked {name} {server}"));
                }
                say("told");
            }
            ["clear"] => {
                seen.clear();
                say("cleared");
            }
            _ => super::obey(gate, order),
        }
    }

    pub(super) fn main() -> io::Result<()> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if let [first, side, seed] = &arguments[..]
            && first == "key"
        {
            let (private, public) = keys(seed.parse().map_err(|_| io::ErrorKind::InvalidInput)?);
            say(if side == "public" { &public } else { &private });
            return Ok(());
        }
        let interface = arguments.first().ok_or(io::ErrorKind::InvalidInput)?;
        let mut card = Card::open(interface)?;
        let mut world = World::new(&["10.77.0.2", "10.77.0.9", "2001:db8::2"]);
        for (seed, addresses) in [
            (1, ["203.0.113.1", "2001:db8:113::1"]),
            (2, ["203.0.114.1", "2001:db8:114::1"]),
        ] {
            world.server(&Setup {
                seed,
                client_seed: seed + 100,
                addresses: &addresses,
                clients: &["10.2.0.2"],
            });
        }
        let push = "PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,ping 3,ping-restart 9";
        let file = world.openvpn("203.0.115.1", "10.8.0.2", push);
        if let Some(place) = arguments.get(1) {
            std::fs::write(place, file)?;
        }
        let given = Ipv4Addr::new(10, 2, 0, 2);
        world.gateway("203.0.116.1", given, Ipv4Addr::new(10, 2, 0, 1));
        for (name, address) in [
            ("one", "203.0.113.1"),
            ("two", "203.0.114.1"),
            ("three", "203.0.116.1"),
            ("web", "198.51.100.1"),
            ("gate", "203.0.117.1"),
        ] {
            world.name(&format!("{name}.example.com"), address);
        }
        let (gate, _) = Gate::open(Manner::default())?;
        world.lead(443, gate.address);
        introduce(&gate);
        let orders = orders();
        let mut seen = BTreeSet::new();
        let mut machine = [0xff; 6];
        say("ready");
        loop {
            while let Ok(order) = orders.try_recv() {
                obey(&mut world, &gate, &mut seen, &order);
            }
            let mut back = world.tick();
            for frame in card.frames()? {
                if frame.len() < HEAD || frame[6..12] == ROUTER {
                    continue;
                }
                machine.copy_from_slice(&frame[6..12]);
                if let Some(answer) = neighbour(&frame) {
                    card.send(&answer)?;
                    continue;
                }
                let length = match frame[12..14] {
                    [8, 0] if frame.len() > 18 => {
                        usize::from(u16::from_be_bytes([frame[16], frame[17]]))
                    }
                    [0x86, 0xdd] if frame.len() > 20 => {
                        usize::from(u16::from_be_bytes([frame[18], frame[19]])) + 40
                    }
                    _ => continue,
                };
                let Some(bytes) = frame.get(HEAD..HEAD + length) else {
                    continue;
                };
                if let Some(parsed) = packet::parse(bytes) {
                    let link = parsed.destination.is_multicast()
                        || parsed.destination.to_string().ends_with(".255");
                    let text = format!(
                        "wire {} > {} {}{}",
                        parsed.source,
                        parsed.destination,
                        parsed.protocol,
                        asked(bytes, &parsed)
                    );
                    if !link && !seen.contains(&text) {
                        say(&text);
                        seen.insert(text);
                    }
                }
                back.extend(world.take(bytes.to_vec()));
            }
            for bytes in back {
                let kind = if bytes[0] >> 4 == 4 {
                    [8, 0]
                } else {
                    [0x86, 0xdd]
                };
                card.send(&[&machine[..], &ROUTER, &kind, &bytes].concat())?;
            }
        }
    }
}
