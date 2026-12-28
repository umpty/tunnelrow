//! The router against a small internet, without a network of the machine.

#[cfg(test)]
mod router {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::State;
    use tunnelrow_core::engine::{BadTunnel, DNS4, Engine, Id, NEAR4, NEAR6, Output, Resolver};
    use tunnelrow_core::import;
    use tunnelrow_core::packet::{self, Kind};
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::{Endpoint, Profile, Secrets};
    use tunnelrow_core::settings::{Guard, Otherwise, Rule, Settings, Target, What};
    use tunnelrow_core::text::Name;
    use tunnelrow_core::wireguard::Device;
    use tunnelrow_lab::world::{Setup, WHO, World, keys};

    const MACHINE: &str = "192.0.2.2";
    const FIRST: &str = "203.0.113.1";
    const SECOND: &str = "203.0.114.1";
    const SAME: &str = "10.2.0.2";

    struct Lab {
        world: World,
        engine: Engine,
        ids: BTreeMap<Id, u16>,
        now: Instant,
        answers: Vec<(u16, Vec<u8>)>,
    }

    #[derive(Debug, PartialEq)]
    enum Heard {
        Data(Vec<u8>),
        /// The type and the code of a refusal.
        Refused(u8, u8),
        Nothing,
    }

    impl Heard {
        fn data(self) -> Vec<u8> {
            match self {
                Self::Data(data) => data,
                other => panic!("{other:?}"),
            }
        }
    }

    struct Vpn {
        profile: Profile,
        secrets: Secrets,
    }

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn vpn(called: &str, seed: u8, server: &str, more: &str) -> Vpn {
        let server = if server.contains(':') {
            format!("[{server}]")
        } else {
            server.to_owned()
        };
        let file = format!(
            "[Interface]\nPrivateKey={}\nAddress={SAME}\n{more}\n[Peer]\nPublicKey={}\nEndpoint={server}:51820\nAllowedIPs=0.0.0.0/0,::/0\n",
            keys(seed + 100).0,
            keys(seed).1
        );
        let read = import::wireguard(name(called), None, file.as_bytes()).unwrap();
        Vpn {
            profile: read.profile,
            secrets: read.secrets,
        }
    }

    impl Lab {
        fn new() -> Self {
            let mut world = World::new(&[MACHINE]);
            world.server(&Setup {
                seed: 1,
                client_seed: 101,
                addresses: &[FIRST, "2001:db8:1::1"],
                clients: &[SAME, "fd01::2"],
            });
            world.server(&Setup {
                seed: 2,
                client_seed: 102,
                addresses: &[SECOND],
                clients: &[SAME],
            });
            Self {
                world,
                engine: Engine::default(),
                ids: BTreeMap::new(),
                now: Instant::now(),
                answers: Vec::new(),
            }
        }

        fn try_add(&mut self, vpn: &Vpn, via: Option<Id>) -> Result<Id, BadTunnel> {
            let (
                Some(wireguard),
                Secrets::WireGuard {
                    private_key,
                    shared_keys,
                },
            ) = (vpn.profile.kind.wireguard(), &vpn.secrets)
            else {
                return Err(BadTunnel::NoCarrier);
            };
            let servers: Vec<SocketAddr> = wireguard
                .peers
                .iter()
                .map(|peer| match &peer.endpoint {
                    Endpoint::Address(address) => *address,
                    Endpoint::Name(..) => "0.0.0.0:0".parse().unwrap(),
                })
                .collect();
            let device = Device::new(wireguard, private_key, shared_keys, &servers, 7);
            self.engine
                .add(Box::new(device), vpn.profile.offer.clone(), via, 1500)
        }

        fn add(&mut self, vpn: &Vpn, via: Option<Id>) -> Id {
            let id = self.try_add(vpn, via).unwrap();
            self.ids.insert(id, 40_000 + u16::try_from(id).unwrap());
            self.tick();
            id
        }

        fn arrange(&mut self, settings: &Settings, on: &[(&Vpn, Id)], resolvers: Vec<Resolver>) {
            let active: Vec<Active<'_>> = on
                .iter()
                .map(|(vpn, id)| Active {
                    name: &vpn.profile.name,
                    offer: &vpn.profile.offer,
                    lost: self.engine.health(*id, self.now).unwrap().state == State::Lost,
                    on: true,
                })
                .collect();
            let names = on
                .iter()
                .map(|(vpn, id)| (vpn.profile.name.clone(), *id))
                .collect();
            self.engine.arrange(
                plan(settings, &active, &["192.0.2.0/24".parse().unwrap()]),
                names,
                resolvers,
            );
        }

        /// Carries packets to and fro until nothing moves. Gives what came back to the machine.
        fn settle(&mut self, output: Vec<Output>) -> Vec<Vec<u8>> {
            let mut near = Vec::new();
            let mut work = output;
            while !work.is_empty() {
                let mut next = Vec::new();
                for output in work {
                    let (tunnel, to, data) = match output {
                        Output::Near(bytes) => {
                            assert!(packet::intact(&bytes), "a checksum is wrong");
                            near.push(bytes);
                            continue;
                        }
                        Output::Far { tunnel, to, data } => (tunnel, to, data),
                        Output::Answer { ticket, data } => {
                            self.answers.push((ticket, data));
                            continue;
                        }
                        Output::Hand { .. } | Output::Tell { .. } | Output::Order { .. } => {
                            panic!("no VPN here has a driver")
                        }
                    };
                    let from = SocketAddr::new(MACHINE.parse().unwrap(), self.ids[&tunnel]);
                    let bytes = packet::datagram(from, to, &data).unwrap();
                    assert!(
                        bytes.len() <= 1500,
                        "{} bytes do not fit on the wire",
                        bytes.len()
                    );
                    for back in self.world.take(bytes) {
                        let parsed = packet::parse(&back).unwrap();
                        let Some(Kind::Ports(from, to)) = packet::kind(&back, &parsed) else {
                            continue;
                        };
                        let id = *self.ids.iter().find(|(_, port)| **port == to).unwrap().0;
                        let data = packet::datagram_data(&back, &parsed).unwrap();
                        self.engine.far(
                            id,
                            SocketAddr::new(parsed.source, from),
                            data,
                            self.now,
                            &mut next,
                        );
                    }
                }
                work = next;
            }
            near
        }

        fn tick(&mut self) {
            let mut output = Vec::new();
            self.engine.tick(self.now, &mut output);
            self.settle(output);
        }

        fn put(&mut self, bytes: Vec<u8>) -> Vec<Vec<u8>> {
            let mut output = Vec::new();
            self.engine.near(bytes, self.now, &mut output);
            self.settle(output)
        }

        /// Asks a host something.
        fn ask(&mut self, host: &str, port: u16, question: &[u8]) -> Heard {
            let to: IpAddr = host.parse().unwrap();
            let from: IpAddr = if to.is_ipv6() {
                NEAR6.into()
            } else {
                NEAR4.into()
            };
            let asked = packet::datagram(
                SocketAddr::new(from, 5000),
                SocketAddr::new(to, port),
                question,
            )
            .unwrap();
            let back = self.put(asked);
            let Some(answer) = back.first() else {
                return Heard::Nothing;
            };
            let parsed = packet::parse(answer).unwrap();
            match packet::datagram_data(answer, &parsed) {
                Some(data) => {
                    assert_eq!((parsed.source, parsed.destination), (to, from));
                    Heard::Data(data.to_vec())
                }
                None => Heard::Refused(answer[parsed.transport], answer[parsed.transport + 1]),
            }
        }

        fn exit(&mut self, host: &str) -> String {
            match self.ask(host, WHO, b"") {
                Heard::Data(data) => String::from_utf8(data).unwrap(),
                other => format!("{other:?}"),
            }
        }
    }

    fn rule(networks: &[&str], to: &str, guard: Guard) -> Rule {
        Rule {
            what: What::Networks(networks.iter().map(|text| text.parse().unwrap()).collect()),
            to: match to {
                "direct" => Target::Direct,
                "block" => Target::Block,
                to => Target::Through(name(to)),
            },
            guard: Some(guard),
        }
    }

    #[test]
    fn two_vpns_with_the_same_address_work_at_the_same_time() {
        let mut lab = Lab::new();
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let (first, second) = (lab.add(&one, None), lab.add(&two, None));
        let settings = Settings {
            rules: vec![rule(&["198.51.100.2/32"], "two", Guard::WhileOn)],
            ..Settings::default()
        };
        lab.arrange(&settings, &[(&one, first), (&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
        assert_eq!(lab.exit("198.51.100.2"), SECOND);
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
    }

    #[test]
    fn one_vpn_runs_through_another() {
        let mut lab = Lab::new();
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let first = lab.add(&one, None);
        let second = lab.add(&two, Some(first));
        lab.arrange(&Settings::default(), &[(&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.1"), SECOND);
        let (first_mtu, second_mtu) = (
            lab.engine.mtu(first).unwrap(),
            lab.engine.mtu(second).unwrap(),
        );
        assert_eq!((first_mtu, second_mtu), (1440, 1360));
        let largest = vec![0; usize::from(second_mtu) - 28];
        assert_eq!(
            lab.ask("198.51.100.1", WHO, &largest).data(),
            SECOND.as_bytes()
        );
        assert_eq!(
            lab.ask("198.51.100.1", WHO, b"size 1348").data().len(),
            1348
        );
        let too_large = vec![0; usize::from(second_mtu) - 27];
        assert_eq!(
            lab.ask("198.51.100.1", WHO, &too_large),
            Heard::Refused(3, 4)
        );
        let seen: Vec<String> = lab
            .world
            .wire
            .keys()
            .map(|(_, to, _)| to.to_string())
            .collect();
        assert_eq!(seen, [FIRST], "the wire shows more than the first server");
    }

    #[test]
    fn a_chain_needs_room_and_an_address_of_the_right_kind() {
        let mut lab = Lab::new();
        let first = lab.add(&vpn("one", 1, FIRST, ""), None);
        assert_eq!(
            lab.try_add(&vpn("six", 2, "2001:db8:1::1", ""), Some(first)),
            Err(BadTunnel::Family)
        );
        assert_eq!(
            lab.try_add(&vpn("lost", 2, SECOND, ""), Some(99)),
            Err(BadTunnel::NoCarrier)
        );
        let mut via = first;
        for at in 0..2 {
            via = lab
                .try_add(
                    &vpn(&format!("hop{at}"), 2, SECOND, "Address=fd00::9"),
                    Some(via),
                )
                .unwrap();
        }
        assert_eq!(
            lab.try_add(&vpn("deep", 2, SECOND, "Address=fd00::9"), Some(via)),
            Err(BadTunnel::Room)
        );
    }

    #[test]
    fn a_dead_vpn_lets_nothing_out_and_says_so() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
        assert_eq!(lab.engine.health(first, lab.now).unwrap().state, State::Up);
        lab.world.power(FIRST, false);
        lab.world.wire.clear();
        assert_eq!(lab.exit("198.51.100.1"), "Nothing");
        lab.now += Duration::from_secs(16);
        assert_eq!(
            lab.engine.health(first, lab.now).unwrap().state,
            State::Lost
        );
        assert!(
            lab.world
                .wire
                .keys()
                .all(|(_, to, _)| to.to_string() == FIRST)
        );
        lab.world.power(FIRST, true);
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
        assert_eq!(lab.engine.health(first, lab.now).unwrap().state, State::Up);
    }

    #[test]
    fn traffic_without_a_way_is_refused_at_once() {
        let mut lab = Lab::new();
        let two = vpn("two", 2, SECOND, "");
        let second = lab.add(&two, None);
        let settings = Settings {
            rules: vec![rule(&["198.51.100.9/32"], "block", Guard::WhileOn)],
            ..Settings::default()
        };
        lab.arrange(&settings, &[(&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.9"), "Refused(3, 13)");
        assert_eq!(
            lab.exit("2001:db8::9"),
            "Refused(1, 0)",
            "this VPN has no IPv6"
        );
        lab.engine.remove(second);
        assert_eq!(lab.exit("198.51.100.1"), "Nothing");
    }

    #[test]
    fn a_packet_with_the_address_of_somebody_else_goes_nowhere() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        let mut output = Vec::new();
        for from in [
            "192.0.2.2:5000",
            "10.2.0.2:5000",
            "198.18.53.2:5000",
            "[2001:db8::2]:5000",
        ] {
            let from: SocketAddr = from.parse().unwrap();
            let to = if from.is_ipv4() {
                "198.51.100.1:7"
            } else {
                "[2001:db8::9]:7"
            };
            let sent = packet::datagram(from, to.parse().unwrap(), b"x").unwrap();
            lab.engine.near(sent, lab.now, &mut output);
            assert_eq!(output, [], "{from}");
        }
    }

    #[test]
    fn ipv6_goes_through_a_vpn_that_has_it() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "Address=fd01::2/128");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        assert_eq!(lab.exit("2001:db8::9"), "2001:db8:1::1");
    }

    #[test]
    fn questions_for_the_dns_go_to_the_vpn_that_knows() {
        let mut lab = Lab::new();
        lab.world.name("example.com", "198.51.100.1");
        lab.world.name("db.corp.example", "10.9.0.7");
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let (first, second) = (lab.add(&one, None), lab.add(&two, None));
        let resolvers = vec![
            Resolver {
                domain: None,
                tunnel: first,
                server: "10.2.0.1".parse().unwrap(),
            },
            Resolver {
                domain: Some("corp.example".parse().unwrap()),
                tunnel: second,
                server: "10.2.0.1".parse().unwrap(),
            },
        ];
        lab.arrange(
            &Settings::default(),
            &[(&one, first), (&two, second)],
            resolvers,
        );
        for (asked, address) in [
            ("example.com", "198.51.100.1"),
            ("db.corp.example", "10.9.0.7"),
        ] {
            let domain = asked.parse().unwrap();
            let answer = lab
                .ask(
                    &DNS4.to_string(),
                    53,
                    &tunnelrow_core::dns::ask(9, &domain, 1),
                )
                .data();
            let found = tunnelrow_core::dns::addresses(&answer, 9, &domain, 1)
                .unwrap()
                .unwrap();
            assert_eq!(found, [address.parse::<IpAddr>().unwrap()]);
        }
        let by: Vec<String> = lab
            .world
            .asked
            .iter()
            .map(|(name, _, by)| format!("{name} {by}"))
            .collect();
        assert_eq!(
            by,
            [
                format!("example.com {FIRST}"),
                format!("db.corp.example {SECOND}")
            ]
        );
        assert_eq!(lab.ask(&DNS4.to_string(), 80, b""), Heard::Refused(3, 13));
    }

    #[test]
    fn a_server_cannot_reach_into_the_machine() {
        let mut lab = Lab::new();
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let (first, second) = (lab.add(&one, None), lab.add(&two, None));
        let settings = Settings {
            rules: vec![rule(&["198.51.100.2/32"], "two", Guard::WhileOn)],
            ..Settings::default()
        };
        lab.arrange(&settings, &[(&one, first), (&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.2"), SECOND);
        let near = |port| SocketAddr::new(SAME.parse().unwrap(), port);
        let far = |text: &str| -> SocketAddr { text.parse().unwrap() };
        for (server, bytes, reaches) in [
            (
                1,
                packet::datagram(far("198.51.100.2:7"), near(5000), b"answer"),
                true,
            ),
            (
                1,
                packet::datagram(far("198.51.100.2:7"), near(22), b"new"),
                false,
            ),
            (
                1,
                packet::datagram(far("198.51.100.3:7"), near(5000), b"other host"),
                false,
            ),
            (
                0,
                packet::datagram(far("198.51.100.2:7"), near(5000), b"other vpn"),
                false,
            ),
            (
                1,
                packet::datagram(
                    far("198.51.100.2:7"),
                    far("198.18.53.2:5000"),
                    b"our address",
                ),
                false,
            ),
            (
                1,
                packet::datagram(far("198.51.100.2:7"), far("127.0.0.1:5000"), b"loopback"),
                false,
            ),
        ] {
            let mut output = Vec::new();
            for back in lab.world.intrude(server, &bytes.unwrap()) {
                let parsed = packet::parse(&back).unwrap();
                let id = if server == 0 { first } else { second };
                let from = SocketAddr::new(parsed.source, 51_820);
                lab.engine.far(
                    id,
                    from,
                    packet::datagram_data(&back, &parsed).unwrap(),
                    lab.now,
                    &mut output,
                );
            }
            let arrived = output
                .iter()
                .any(|output| matches!(output, Output::Near(_)));
            assert_eq!(arrived, reaches);
        }
    }

    #[test]
    fn a_changed_rule_counts_for_what_is_open() {
        let mut lab = Lab::new();
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let (first, second) = (lab.add(&one, None), lab.add(&two, None));
        let to = |to: &str| Settings {
            otherwise: Otherwise {
                target: Some(Target::Through(name(to))),
                guard: None,
            },
            ..Settings::default()
        };
        lab.arrange(&to("one"), &[(&one, first), (&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
        lab.arrange(&to("two"), &[(&one, first), (&two, second)], Vec::new());
        assert_eq!(lab.exit("198.51.100.1"), SECOND);
    }

    #[test]
    fn packets_that_wait_for_the_keys_come_through_whole() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.try_add(&one, None).unwrap();
        lab.ids.insert(first, 40_000);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        let question = vec![b'x'; 1400];
        assert_eq!(
            lab.ask("198.51.100.1", WHO, &question).data(),
            FIRST.as_bytes()
        );
    }

    #[test]
    fn a_web_server_answers_through_a_chain() {
        let mut lab = Lab::new();
        let (one, two) = (vpn("one", 1, FIRST, ""), vpn("two", 2, SECOND, ""));
        let first = lab.add(&one, None);
        let second = lab.add(&two, Some(first));
        lab.arrange(&Settings::default(), &[(&two, second)], Vec::new());
        let mut open = vec![
            0x13, 0x88, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let head = packet::datagram(
            "198.18.53.1:1".parse().unwrap(),
            "198.51.100.1:1".parse().unwrap(),
            &[0; 12],
        )
        .unwrap();
        let mut bytes = head[..20].to_vec();
        bytes.append(&mut open);
        bytes[9] = packet::TCP;
        packet::seal(&mut bytes);
        let back = lab.put(bytes);
        let answer = back.first().expect("an answer");
        assert_eq!(
            answer[packet::parse(answer).unwrap().transport + 13],
            0x12,
            "no connection was offered"
        );
    }

    /// Cuts a packet of IPv4 the way a system does that has a smaller network.
    fn cut(whole: &[u8], size: usize) -> Vec<Vec<u8>> {
        let body = &whole[20..];
        let pieces = body.chunks(size).enumerate().map(|(at, piece)| {
            let more = (at + 1) * size < body.len();
            let mut packet = [&whole[..20], piece].concat();
            let length = u16::try_from(packet.len()).unwrap();
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[4..6].copy_from_slice(&[7, 7]);
            let place = u16::try_from(at * size / 8).unwrap() | if more { 0x2000 } else { 0 };
            packet[6..8].copy_from_slice(&place.to_be_bytes());
            packet[10..12].fill(0);
            let sum: u32 = packet[..20]
                .chunks(2)
                .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
                .sum();
            let sum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap();
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            packet
        });
        pieces.collect()
    }

    #[test]
    fn pieces_follow_the_first_one() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        let near = SocketAddr::new(NEAR4.into(), 5000);
        let far = "198.51.100.1:7".parse().unwrap();
        let pieces = cut(&packet::datagram(near, far, &[1; 2000]).unwrap(), 1400);
        lab.world.wire.clear();
        for piece in pieces.iter().rev() {
            lab.put(piece.clone());
        }
        assert_eq!(
            lab.world.wire.values().sum::<u64>(),
            1,
            "a piece went out before the first one said where"
        );
        lab.put(pieces[1].clone());
        assert_eq!(lab.world.wire.values().sum::<u64>(), 2);
        let answer = packet::datagram(
            far,
            SocketAddr::new(SAME.parse().unwrap(), 5000),
            &[2; 2000],
        )
        .unwrap();
        let mut output = Vec::new();
        for piece in cut(&answer, 1400) {
            for back in lab.world.intrude(0, &piece) {
                let parsed = packet::parse(&back).unwrap();
                let data = packet::datagram_data(&back, &parsed).unwrap();
                lab.engine.far(
                    first,
                    format!("{FIRST}:51820").parse().unwrap(),
                    data,
                    lab.now,
                    &mut output,
                );
            }
        }
        assert_eq!(output.len(), 2, "an answer in pieces did not come through");
    }

    fn echo(from: &str, to: &str, kind: u8) -> Vec<u8> {
        let mut bytes = packet::datagram(
            format!("{from}:1").parse().unwrap(),
            format!("{to}:1").parse().unwrap(),
            &[0; 8],
        )
        .unwrap();
        bytes[9] = packet::ICMP;
        bytes[20..].fill(0);
        bytes[20] = kind;
        bytes[24..26].copy_from_slice(&[0x12, 0x34]);
        packet::seal(&mut bytes);
        bytes
    }

    #[test]
    fn a_ping_and_an_error_about_a_packet_come_back() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        lab.put(echo("198.18.53.1", "198.51.100.1", 8));
        assert_eq!(lab.exit("198.51.100.1"), FIRST);
        let sent = packet::datagram(
            format!("{SAME}:5000").parse().unwrap(),
            "198.51.100.1:7".parse().unwrap(),
            b"x",
        )
        .unwrap();
        let parsed = packet::parse(&sent).unwrap();
        let error = packet::refuse(
            &sent,
            &parsed,
            "192.0.2.200".parse().unwrap(),
            packet::Refusal::NoRoute,
        )
        .unwrap();
        let other = packet::datagram(
            format!("{SAME}:5001").parse().unwrap(),
            "198.51.100.1:7".parse().unwrap(),
            b"x",
        )
        .unwrap();
        let stranger = packet::refuse(
            &other,
            &packet::parse(&other).unwrap(),
            "192.0.2.200".parse().unwrap(),
            packet::Refusal::NoRoute,
        )
        .unwrap();
        for (bytes, reaches) in [
            (echo("198.51.100.1", SAME, 0), true),
            (echo("198.51.100.2", SAME, 0), false),
            (echo("198.51.100.1", SAME, 8), false),
            (error, true),
            (stranger, false),
        ] {
            let mut output = Vec::new();
            for back in lab.world.intrude(0, &bytes) {
                let parsed = packet::parse(&back).unwrap();
                let data = packet::datagram_data(&back, &parsed).unwrap();
                lab.engine.far(
                    first,
                    format!("{FIRST}:51820").parse().unwrap(),
                    data,
                    lab.now,
                    &mut output,
                );
            }
            assert_eq!(!output.is_empty(), reaches);
            if let Some(Output::Near(bytes)) = output.first() {
                assert!(packet::intact(bytes));
                let parsed = packet::parse(bytes).unwrap();
                if let Some(Kind::About(at)) = packet::kind(bytes, &parsed) {
                    let (inner, _) = packet::quoted(bytes, at).unwrap();
                    assert_eq!(
                        inner.source,
                        IpAddr::from(NEAR4),
                        "the error names an address that this machine does not have"
                    );
                }
            }
        }
    }

    #[test]
    fn a_question_of_our_own_comes_back_to_us() {
        let mut lab = Lab::new();
        let one = vpn("one", 1, FIRST, "");
        let first = lab.add(&one, None);
        lab.arrange(&Settings::default(), &[(&one, first)], Vec::new());
        let mut output = Vec::new();
        let ticket = lab
            .engine
            .ask(
                first,
                "198.51.100.1:7".parse().unwrap(),
                b"",
                lab.now,
                &mut output,
            )
            .unwrap();
        assert_eq!(
            lab.settle(output),
            Vec::<Vec<u8>>::new(),
            "a program saw our own question"
        );
        assert_eq!(lab.answers, [(ticket, FIRST.as_bytes().to_vec())]);
        let mut output = Vec::new();
        assert_eq!(
            lab.engine.ask(
                first,
                "[2001:db8::1]:7".parse().unwrap(),
                b"",
                lab.now,
                &mut output
            ),
            None
        );
        lab.engine.forget(ticket);
        lab.engine.remove(first);
        assert_eq!(lab.engine.traffic(first), None);
    }

    #[test]
    fn new_keys_are_agreed_on_after_a_sleep() {
        let mut lab = Lab::new();
        let first = lab.add(&vpn("one", 1, FIRST, ""), None);
        lab.world.wire.clear();
        lab.engine.renew();
        lab.now += Duration::from_secs(6);
        lab.tick();
        assert!(lab.world.wire.values().sum::<u64>() > 0);
        assert_eq!(lab.engine.health(first, lab.now).unwrap().state, State::Up);
        let traffic = lab.engine.traffic(first).unwrap();
        assert_eq!(
            (traffic.sent, traffic.received, lab.engine.flows()),
            (0, 0, 0)
        );
    }
}
