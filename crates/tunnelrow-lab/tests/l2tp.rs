//! L2TP over `IPsec` on the router, against the server of the lab. Real servers are in `live/l2tp`.

#[cfg(test)]
mod l2tp {
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, State};
    use tunnelrow_core::apart::{About, Apart, Order, Reply};
    use tunnelrow_core::engine::{Engine, Id, NEAR4, Output};
    use tunnelrow_core::import;
    use tunnelrow_core::kind::{Answer, News, Purpose, Question};
    use tunnelrow_core::l2tp::{Device, L2tp};
    use tunnelrow_core::packet::{self, Kind};
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::{Kind as VpnKind, Offer, Profile, SecretText, Secrets};
    use tunnelrow_core::settings::Settings;
    use tunnelrow_core::text::Name;
    use tunnelrow_core::wireguard;
    use tunnelrow_lab::gateway::{Gateway, PASSWORD, SECRET, Said, USER};
    use tunnelrow_lab::world::{Setup, WHO, World, keys};

    const MACHINE: &str = "192.0.2.2";
    const GATEWAY: &str = "203.0.115.1";
    const WIREGUARD: &str = "203.0.113.1";
    const HOST: &str = "198.51.100.1";
    const PORT: u16 = 40_000;
    const SERVER6: &str = "2001:db8:115::1";
    const MACHINE6: &str = "2001:db8::2";

    struct Lab {
        world: World,
        engine: Engine,
        now: Instant,
        news: Vec<News>,
        /// An adapter in another process, as the service has it.
        apart: Option<(Id, Device)>,
    }

    fn settings() -> L2tp {
        L2tp {
            server: format!("{GATEWAY}:500").try_into().unwrap(),
            user: USER.to_owned(),
            local_name: None,
            old_ciphers: false,
        }
    }

    fn everything() -> Offer {
        Offer {
            networks: vec!["0.0.0.0/0".parse().unwrap()],
            ..Offer::default()
        }
    }

    fn text(text: &str) -> SecretText {
        SecretText::new(text.to_owned())
    }

    fn known(secret: &str, password: &str) -> BTreeMap<Purpose, SecretText> {
        [
            (Purpose::SharedSecret, text(secret)),
            (Purpose::Password, text(password)),
        ]
        .into()
    }

    fn answer(said: &str) -> Answer {
        Answer::Text {
            text: text(said),
            keep: false,
        }
    }

    impl Lab {
        fn new() -> Self {
            let mut world = World::new(&[MACHINE, MACHINE6]);
            world.server(&Setup {
                seed: 1,
                client_seed: 101,
                addresses: &[WIREGUARD],
                clients: &["10.2.0.2"],
            });
            world.gateway(
                GATEWAY,
                Ipv4Addr::new(10, 2, 0, 2),
                Ipv4Addr::new(10, 2, 0, 1),
            );
            Self {
                world,
                engine: Engine::default(),
                now: Instant::now(),
                news: Vec::new(),
                apart: None,
            }
        }

        fn add(&mut self, texts: BTreeMap<Purpose, SecretText>, via: Option<Id>) -> Id {
            self.add_with(settings(), texts, via)
        }

        fn add_with(
            &mut self,
            settings: L2tp,
            texts: BTreeMap<Purpose, SecretText>,
            via: Option<Id>,
        ) -> Id {
            let local = if via.is_some() { "10.2.0.2" } else { MACHINE };
            let device = Device::new(
                settings,
                everything(),
                texts,
                GATEWAY.parse().unwrap(),
                local.parse().unwrap(),
                if via.is_some() { 1420 } else { 1500 },
            );
            let id = self
                .engine
                .add(Box::new(device), everything(), via, 1500)
                .unwrap();
            self.wait(Duration::from_secs(2));
            id
        }

        fn wireguard(&mut self, via: Option<Id>) -> Id {
            let file = format!(
                "[Interface]\nPrivateKey={}\nAddress=10.2.0.2\n[Peer]\nPublicKey={}\nEndpoint={WIREGUARD}:51820\nAllowedIPs=0.0.0.0/0\n",
                keys(101).0,
                keys(1).1
            );
            let read = import::wireguard("wg".parse().unwrap(), None, file.as_bytes()).unwrap();
            let Secrets::WireGuard {
                private_key,
                shared_keys,
            } = &read.secrets
            else {
                panic!("keys")
            };
            let device = wireguard::Device::new(
                read.profile.kind.wireguard().unwrap(),
                private_key,
                shared_keys,
                &[SocketAddr::new(WIREGUARD.parse().unwrap(), 51820)],
                7,
            );
            let id = self
                .engine
                .add(Box::new(device), read.profile.offer, via, 1500)
                .unwrap();
            self.wait(Duration::from_secs(1));
            id
        }

        fn wait(&mut self, time: Duration) {
            let end = self.now + time;
            while self.now < end {
                self.now += Duration::from_millis(200);
                let mut output = Vec::new();
                self.engine.tick(self.now, &mut output);
                if let Some((_, device)) = &mut self.apart {
                    let mut actions = Vec::new();
                    device.tick(self.now, &mut actions);
                    output.extend(self.replies(actions));
                }
                self.carry(output);
            }
        }

        fn carry(&mut self, output: Vec<Output>) -> Vec<Vec<u8>> {
            let mut near = Vec::new();
            let mut queue = std::collections::VecDeque::from(output);
            while let Some(one) = queue.pop_front() {
                match one {
                    Output::Near(packet) => near.push(packet),
                    Output::Far { tunnel, to, data } => {
                        let own = SocketAddr::new(
                            if to.is_ipv6() { MACHINE6 } else { MACHINE }
                                .parse()
                                .unwrap(),
                            PORT + u16::try_from(tunnel).unwrap(),
                        );
                        let headers = if to.is_ipv6() { 48 } else { 28 };
                        assert!(
                            data.len() + headers <= 1500,
                            "{} bytes on the wire",
                            data.len()
                        );
                        let sent = packet::datagram(own, to, &data).unwrap();
                        for back in self.world.take(sent) {
                            let parsed = packet::parse(&back).unwrap();
                            let Some(Kind::Ports(from, _)) = packet::kind(&back, &parsed) else {
                                continue;
                            };
                            let data = packet::datagram_data(&back, &parsed).unwrap().to_vec();
                            let from = SocketAddr::new(parsed.source, from);
                            let mut more = Vec::new();
                            self.engine.far(tunnel, from, &data, self.now, &mut more);
                            queue.extend(more);
                        }
                    }
                    Output::Tell { tunnel, news } => {
                        if let News::Offer(offer) = &news {
                            offer.check().unwrap();
                            self.engine.offer(tunnel, offer.clone(), 1500).unwrap();
                        }
                        self.news.push(news);
                    }
                    Output::Order { tunnel, order } => {
                        let mut line = Vec::new();
                        order.write(&mut line).unwrap();
                        let read = Order::read(&mut line.as_slice()).unwrap();
                        assert_eq!(read, order);
                        let (id, mut device) = self.apart.take().unwrap();
                        assert_eq!(id, tunnel);
                        let mut actions = Vec::new();
                        read.act(&mut device, self.now, &mut actions);
                        self.apart = Some((id, device));
                        queue.extend(self.replies(actions));
                    }
                    other => panic!("{other:?}"),
                }
            }
            near
        }

        /// What the other process says, as the service takes it.
        fn replies(&mut self, actions: Vec<Action>) -> Vec<Output> {
            let mut output = Vec::new();
            let Some((id, device)) = &self.apart else {
                return output;
            };
            let id = *id;
            let about = Reply::About(About::of(device, self.now));
            let said = actions.into_iter().filter_map(Reply::from_action);
            for reply in std::iter::once(about).chain(said).chain([Reply::Bye]) {
                let mut line = Vec::new();
                reply.write(&mut line).unwrap();
                let read = Reply::read(&mut line.as_slice()).unwrap();
                assert_eq!(read, reply);
                match read {
                    Reply::Send { to, data } => {
                        let action = Action::Send { to, data };
                        self.engine.perform(id, action, self.now, &mut output);
                    }
                    Reply::Receive(packet) => {
                        self.engine.handed(id, packet, self.now, &mut output);
                    }
                    Reply::Tell(news) => output.push(Output::Tell { tunnel: id, news }),
                    Reply::About(about) => self.engine.learn(id, about, self.now),
                    Reply::Bye => {}
                }
            }
            output
        }

        /// Changes how the server is, before the client comes.
        fn change(&mut self, change: impl FnOnce(&mut Gateway)) {
            let nothing = |gateway: &mut Gateway| {
                change(gateway);
                Said::default()
            };
            assert_eq!(self.world.with_gateway(nothing).len(), 0);
        }

        /// Lets the server say something by itself.
        fn says(&mut self, id: Id, act: impl FnOnce(&mut Gateway) -> Said) {
            let came = self.world.with_gateway(act);
            assert_eq!(came.len(), 1);
            for back in came {
                let parsed = packet::parse(&back).unwrap();
                let Some(Kind::Ports(from, _)) = packet::kind(&back, &parsed) else {
                    panic!("a datagram")
                };
                let data = packet::datagram_data(&back, &parsed).unwrap().to_vec();
                let from = SocketAddr::new(parsed.source, from);
                let mut output = Vec::new();
                self.engine.far(id, from, &data, self.now, &mut output);
                // The same again changes nothing.
                self.engine.far(id, from, &data, self.now, &mut output);
                self.carry(output);
            }
        }

        fn everything_through(&mut self, id: Id) {
            let name: Name = "it".parse().unwrap();
            let offer = Offer {
                addresses: vec!["10.2.0.2".parse().unwrap()],
                networks: vec!["0.0.0.0/0".parse().unwrap()],
                ..Offer::default()
            };
            let active = Active {
                name: &name,
                offer: &offer,
                lost: false,
                on: true,
            };
            let table = plan(&Settings::default(), &[active], &[]);
            self.engine
                .arrange(table, [(name.clone(), id)].into(), Vec::new());
        }

        #[expect(
            clippy::unwrap_in_result,
            reason = "nothing is an answer, and a broken packet is a fault"
        )]
        fn ask(&mut self, data: &[u8]) -> Option<Vec<u8>> {
            let near = SocketAddr::new(NEAR4.into(), 4000);
            let far = SocketAddr::new(HOST.parse().unwrap(), WHO);
            let packet = packet::datagram(near, far, data).unwrap();
            let mut output = Vec::new();
            self.engine.near(packet, self.now, &mut output);
            let back = self.carry(output).pop()?;
            let parsed = packet::parse(&back).unwrap();
            assert!(packet::intact(&back));
            Some(packet::datagram_data(&back, &parsed)?.to_vec())
        }

        fn state(&self, id: Id) -> State {
            self.engine.health(id, self.now).unwrap().state
        }

        fn answer(&mut self, id: Id, answer: Answer) {
            let mut output = Vec::new();
            self.engine.answer(id, answer, self.now, &mut output);
            self.carry(output);
            self.wait(Duration::from_secs(5));
        }

        fn asks(&self) -> Option<Purpose> {
            match self.news.last()? {
                News::Ask(Question::Text { purpose, .. }) => Some(*purpose),
                _ => None,
            }
        }
    }

    #[test]
    fn it_connects_and_says_what_it_was_given() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        let Some(News::Offer(offer)) = lab.news.last().cloned() else {
            panic!("{:?}", lab.news)
        };
        assert_eq!(offer.addresses, ["10.2.0.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(offer.dns, ["10.2.0.1".parse::<IpAddr>().unwrap()]);
        assert!(!lab.engine.weak(id));
        lab.everything_through(id);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        let most = usize::from(lab.engine.mtu(id).unwrap()) - 28;
        assert_eq!(lab.ask(&vec![b'x'; most]).unwrap(), GATEWAY.as_bytes());
        assert!(
            lab.world
                .wire
                .keys()
                .all(|(_, to, _)| to.to_string() == GATEWAY),
            "{:?}",
            lab.world.wire
        );
    }

    #[test]
    fn what_is_not_known_is_asked_one_by_one() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        assert!(lab.world.wire.is_empty());
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        lab.answer(id, answer(SECRET));
        assert_eq!(lab.asks(), Some(Purpose::Password));
        assert_eq!(lab.state(id), State::Asks);
        lab.answer(id, answer(PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_wrong_password_is_never_tried_again() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer(SECRET));
        lab.answer(id, answer("wrong"));
        assert!(lab.news.contains(&News::Refused(Purpose::Password)));
        assert_eq!(lab.asks(), Some(Purpose::Password));
        let before = lab.world.wire.clone();
        lab.wait(Duration::from_mins(5));
        lab.engine.renew();
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.world.wire, before);
        lab.answer(id, answer(PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_wrong_secret_is_asked_again() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer("wrong"));
        lab.answer(id, answer(PASSWORD));
        assert_eq!(lab.state(id), State::Connecting);
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        lab.answer(id, answer(SECRET));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn it_runs_through_another_vpn_and_carries_one() {
        let mut lab = Lab::new();
        let outer = lab.wireguard(None);
        let inner = lab.add(known(SECRET, PASSWORD), Some(outer));
        assert_eq!(lab.state(inner), State::Up);
        lab.everything_through(inner);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        let most = usize::from(lab.engine.mtu(inner).unwrap()) - 28;
        assert!(lab.ask(&vec![b'x'; most]).is_some());
        assert!(
            lab.world
                .wire
                .keys()
                .all(|(_, to, _)| to.to_string() == WIREGUARD)
        );

        let mut lab = Lab::new();
        let outer = lab.add(known(SECRET, PASSWORD), None);
        let inner = lab.wireguard(Some(outer));
        lab.everything_through(inner);
        assert_eq!(lab.ask(b"who").unwrap(), WIREGUARD.as_bytes());
        assert!(
            lab.world
                .wire
                .keys()
                .all(|(_, to, _)| to.to_string() == GATEWAY)
        );
    }

    #[test]
    fn a_server_that_goes_away_is_noticed_and_found_again() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        lab.everything_through(id);
        lab.world.power(GATEWAY, false);
        assert_eq!(lab.ask(b"who"), None);
        lab.wait(Duration::from_mins(2));
        assert_eq!(lab.state(id), State::Lost);
        assert_eq!(lab.ask(b"who"), None);
        lab.world.power(GATEWAY, true);
        lab.wait(Duration::from_secs(40));
        assert_eq!(lab.state(id), State::Up);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        assert!(
            lab.world
                .wire
                .keys()
                .all(|(_, to, _)| to.to_string() == GATEWAY)
        );
    }

    #[test]
    fn it_stays_up_for_a_day_with_new_keys() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        lab.everything_through(id);
        for hour in 0..24 {
            lab.wait(Duration::from_hours(1));
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes(), "hour {hour}");
            let agreed = lab.engine.health(id, lab.now).unwrap().agreed.unwrap();
            assert!(agreed < Duration::from_hours(1), "{agreed:?}");
        }
        let offers = lab.news.iter();
        let offers = offers.filter(|news| matches!(news, News::Offer(_)));
        assert_eq!(offers.count(), 1);
    }

    #[test]
    fn it_connects_again_while_the_server_holds_the_old_tunnel() {
        let mut lab = Lab::new();
        for _ in 0..2 {
            let id = lab.add(known(SECRET, PASSWORD), None);
            lab.wait(Duration::from_secs(4));
            assert_eq!(lab.state(id), State::Up);
            lab.everything_through(id);
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
            let mut output = Vec::new();
            lab.engine.close(id, lab.now, &mut output);
            lab.carry(output);
            lab.engine.remove(id);
        }
    }

    #[test]
    fn a_password_that_worked_is_not_forgotten_and_not_repeated() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.busy = 1);
        let id = lab.add(known(SECRET, PASSWORD), None);
        assert_eq!(lab.asks(), Some(Purpose::Password));
        assert!(!lab.news.contains(&News::Refused(Purpose::Password)));
        let told = |news: &News| matches!(news, News::Problem { reason } if reason.contains("may still hold"));
        assert!(lab.news.iter().any(told));
        let before = lab.world.wire.clone();
        lab.wait(Duration::from_mins(5));
        lab.engine.renew();
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.world.wire, before);
        lab.answer(id, answer(PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_that_takes_only_one_port_is_tried_again() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        let mut output = Vec::new();
        lab.engine.close(id, lab.now, &mut output);
        lab.carry(output);
        lab.engine.remove(id);
        lab.change(|gateway| gateway.strict = true);
        let id = lab.add(known(SECRET, PASSWORD), None);
        lab.wait(Duration::from_secs(20));
        // Neither the secret nor the ciphers are wrong, and nobody is asked for anything.
        assert_eq!(lab.state(id), State::Lost);
        assert_eq!(lab.asks(), None);
        lab.change(Gateway::lets_go);
        lab.wait(Duration::from_secs(40));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_from_before_the_rfc_works_too() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.draft = true);
        let id = lab.add(known(SECRET, PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        lab.everything_through(id);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        lab.says(id, Gateway::new_keys);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
    }

    #[test]
    fn a_server_that_wants_new_keys_sooner_gets_them() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.life = Some(300));
        let id = lab.add(known(SECRET, PASSWORD), None);
        for _ in 0..10 {
            lab.wait(Duration::from_mins(1));
            let agreed = lab.engine.health(id, lab.now).unwrap().agreed.unwrap();
            assert!(agreed < Duration::from_secs(300), "{agreed:?}");
        }
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_with_an_address_of_ipv6() {
        let mut lab = Lab::new();
        let (client, dns) = (Ipv4Addr::new(10, 2, 0, 3), Ipv4Addr::new(10, 2, 0, 1));
        lab.world.gateway(SERVER6, client, dns);
        let server = L2tp {
            server: format!("[{SERVER6}]:500").try_into().unwrap(),
            ..settings()
        };
        let texts = known(SECRET, PASSWORD);
        let (to, from) = (SERVER6.parse().unwrap(), MACHINE6.parse().unwrap());
        let device = Device::new(server, everything(), texts, to, from, 1500);
        let id = lab
            .engine
            .add(Box::new(device), everything(), None, 1500)
            .unwrap();
        lab.wait(Duration::from_secs(2));
        assert_eq!(lab.state(id), State::Up);
        let mtu = lab.engine.mtu(id).unwrap();
        assert!((1300..1400).contains(&mtu), "{mtu}");
    }

    #[test]
    fn a_profile_is_the_same_after_writing_and_reading() {
        let new = |server: &str| {
            let kind = VpnKind::L2tp(L2tp {
                server: server.to_owned().try_into().unwrap(),
                local_name: Some("office".to_owned()),
                ..settings()
            });
            Profile::new("it".parse().unwrap(), None, everything(), kind).unwrap()
        };
        for server in ["vpn.example.com:500", "203.0.113.7:500"] {
            let profile = new(server);
            let text = serde_json::to_string(&profile).unwrap();
            assert_eq!(serde_json::from_str::<Profile>(&text).unwrap(), profile);
            assert_eq!(profile.kind.name(), "l2tp");
            assert!(!profile.kind.knows_offer());
            assert!(profile.kind.wireguard().is_none());
            let ports: Vec<String> = profile
                .kind
                .servers()
                .into_iter()
                .map(|(server, _)| server.to_string())
                .collect();
            assert_eq!(ports, [server.to_owned(), server.replace(":500", ":4500")]);
            let texts = known(SECRET, PASSWORD);
            assert!(profile.fits(&Secrets::Texts(BTreeMap::new())).is_ok());
            assert!(profile.fits(&Secrets::Texts(texts.clone())).is_ok());
            let strange = [(Purpose::Passphrase, SecretText::new("x".to_owned()))].into();
            assert!(profile.fits(&Secrets::Texts(strange)).is_err());
        }
        // Hostile text does not get past this either.
        let text = serde_json::to_string(&new("vpn.example.com:500")).unwrap();
        for (from, to) in [
            (":500", ":4500"),
            ("\"eva\"", "\"\""),
            ("0.0.0.0/0", "0.0.0.0/99"),
            ("\"user\"", "\"script\""),
        ] {
            assert_ne!(text, text.replace(from, to));
            assert!(serde_json::from_str::<Profile>(&text.replace(from, to)).is_err());
        }
    }

    #[test]
    fn it_calls_itself_as_the_user_wants() {
        for own in ["office", "eva@example.com"] {
            let named = L2tp {
                local_name: Some(own.to_owned()),
                ..settings()
            };
            let mut lab = Lab::new();
            let id = lab.add_with(named, known(SECRET, PASSWORD), None);
            assert_eq!(lab.state(id), State::Up);
            let kind = if own.contains('@') { 3 } else { 2 };
            lab.change(|gateway| {
                assert_eq!(gateway.identity[0], kind);
                assert_eq!(gateway.identity[4..], *own.as_bytes());
            });
        }
    }

    #[test]
    fn a_wish_that_makes_no_sense_changes_nothing() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, Answer::Trust {});
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        assert!(lab.world.wire.is_empty());
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.state(id), State::Asks);
        assert_eq!(lab.engine.health(id, lab.now).unwrap().agreed, None);
    }

    #[test]
    fn it_does_the_same_in_another_process() {
        let mut lab = Lab::new();
        for _ in 0..2 {
            let texts = known(SECRET, PASSWORD);
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let device = Device::new(settings(), everything(), texts, server, local, 1500);
            let end = Apart::new(device.servers(), lab.now);
            let id = lab
                .engine
                .add(Box::new(end), everything(), None, 1500)
                .unwrap();
            lab.apart = Some((id, device));
            lab.wait(Duration::from_secs(2));
            assert_eq!(lab.state(id), State::Up);
            lab.everything_through(id);
            let most = usize::from(lab.engine.mtu(id).unwrap()) - 28;
            assert_eq!(lab.ask(&vec![b'x'; most]).unwrap(), GATEWAY.as_bytes());
            lab.engine.renew();
            // The keys stay until the server answered, and then they go too.
            lab.carry(vec![Output::Order {
                tunnel: id,
                order: Order::Leave,
            }]);
            let (_, mut device) = lab.apart.take().unwrap();
            let mut actions = Vec::new();
            assert!(device.leave(lab.now, &mut actions));
            let sent = |action: &&Action| matches!(action, Action::Send { .. });
            assert_eq!(actions.iter().filter(sent).count(), 4);
            assert!(device.leave(lab.now, &mut actions));
            lab.engine.remove(id);
            // The next one comes when the server has let go.
            lab.change(Gateway::lets_go);
        }
    }

    #[test]
    fn a_goodbye_ends_without_an_answer_too() {
        let mut lab = Lab::new();
        let texts = known(SECRET, PASSWORD);
        let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
        let mut device = Device::new(settings(), everything(), texts, server, local, 1500);
        let id = lab.engine.add(
            Box::new(Apart::new(device.servers(), lab.now)),
            everything(),
            None,
            1500,
        );
        lab.apart = Some((id.unwrap(), device));
        lab.wait(Duration::from_secs(2));
        (_, device) = lab.apart.take().unwrap();
        let mut actions = Vec::new();
        device.close(lab.now, &mut actions);
        actions.clear();
        assert!(!device.leave(lab.now, &mut actions));
        assert_eq!(actions, []);
        assert!(device.leave(lab.now + Duration::from_secs(1), &mut actions));
        assert_eq!(actions.len(), 4);
    }

    #[test]
    fn it_says_goodbye() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        let mut output = Vec::new();
        lab.engine.close(id, lab.now, &mut output);
        // PPP, the call and the tunnel. The keys go when the server confirmed these.
        assert_eq!(output.len(), 3);
        assert_eq!(lab.state(id), State::Ended);
    }

    #[test]
    fn a_server_may_ask_for_new_keys_and_whether_we_are_there() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        lab.everything_through(id);
        for _ in 0..5 {
            lab.says(id, Gateway::new_keys);
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
            lab.says(id, Gateway::are_you_there);
            lab.wait(Duration::from_secs(1));
        }
        lab.wait(Duration::from_mins(5));
        lab.change(|gateway| assert!(gateway.questions > 0));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_may_end_it() {
        for everything in [false, true] {
            let mut lab = Lab::new();
            let id = lab.add(known(SECRET, PASSWORD), None);
            lab.everything_through(id);
            lab.says(id, |gateway| gateway.delete(everything));
            // Without the agreement the keys of ESP are still good.
            assert_eq!(lab.state(id) == State::Up, everything);
            lab.wait(Duration::from_secs(10));
            assert_eq!(lab.state(id), State::Up);
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        }
    }

    #[test]
    fn old_ciphers_are_only_for_a_vpn_that_may_use_them() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.old = true);
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer(SECRET));
        lab.answer(id, answer(PASSWORD));
        lab.wait(Duration::from_secs(4));
        assert_eq!(lab.state(id), State::Ended);
        let Some(News::Ended { reason }) = lab.news.last() else {
            panic!("{:?}", lab.news)
        };
        assert!(reason.contains("ciphers"), "{reason}");

        let old = L2tp {
            old_ciphers: true,
            ..settings()
        };
        let id = lab.add_with(old, known(SECRET, PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        assert!(lab.engine.weak(id));
        lab.everything_through(id);
        let most = usize::from(lab.engine.mtu(id).unwrap()) - 28;
        assert_eq!(lab.ask(&vec![b'x'; most]).unwrap(), GATEWAY.as_bytes());
    }

    #[test]
    fn a_server_that_starts_and_knows_nothing_yet_is_not_the_end() {
        let mut lab = Lab::new();
        let id = lab.add(known(SECRET, PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        lab.world.power(GATEWAY, false);
        lab.wait(Duration::from_mins(2));
        lab.change(|gateway| gateway.refuses = Some(14));
        lab.world.power(GATEWAY, true);
        lab.wait(Duration::from_mins(2));
        assert_eq!(lab.state(id), State::Lost);
        lab.change(|gateway| gateway.refuses = None);
        lab.wait(Duration::from_secs(60));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_secret_that_changed_is_asked_after_some_tries() {
        let mut lab = Lab::new();
        let id = lab.add(known("the one from before", PASSWORD), None);
        lab.wait(Duration::from_secs(30));
        assert_eq!(lab.asks(), None);
        lab.wait(Duration::from_mins(3));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        lab.answer(id, answer(SECRET));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_refusal_that_nobody_proved_is_not_the_end() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.refuses = Some(29));
        let id = lab.add(known(SECRET, PASSWORD), None);
        lab.wait(Duration::from_secs(5));
        assert_eq!(lab.state(id), State::Lost);
        let told = |news: &News| matches!(news, News::Problem { reason } if reason.contains("29"));
        assert!(lab.news.iter().any(told), "{:?}", lab.news);
        lab.change(|gateway| gateway.refuses = None);
        lab.wait(Duration::from_secs(40));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_profile_says_what_goes_through_it() {
        for broken in [
            L2tp {
                user: String::new(),
                ..settings()
            },
            L2tp {
                user: "eva\u{7}".to_owned(),
                ..settings()
            },
            L2tp {
                server: format!("{GATEWAY}:4500").try_into().unwrap(),
                ..settings()
            },
        ] {
            let kind = tunnelrow_core::profile::Kind::L2tp(broken);
            assert!(Profile::new("it".parse().unwrap(), None, everything(), kind).is_err());
        }
        let new = |offer| {
            let kind = tunnelrow_core::profile::Kind::L2tp(settings());
            Profile::new("it".parse().unwrap(), None, offer, kind)
        };
        assert!(new(Offer::default()).is_err());
        assert!(new(everything()).is_ok());
    }

    proptest! {
        #[test]
        fn nothing_that_a_stranger_sends_breaks_it(
            noise in proptest::collection::vec(any::<u8>(), 0..300),
            shared in any::<bool>(),
            like_ike in any::<bool>(),
        ) {
            let mut lab = Lab::new();
            let id = lab.add(known(SECRET, PASSWORD), None);
            let mut data = noise;
            if like_ike && data.len() > 28 {
                let length = u32::try_from(data.len()).unwrap();
                data[17] = 0x10;
                data[24..28].copy_from_slice(&length.to_be_bytes());
                if shared {
                    data.splice(..0, [0; 4]);
                }
            }
            let from = SocketAddr::new(GATEWAY.parse().unwrap(), if shared { 4500 } else { 500 });
            let mut output = Vec::new();
            lab.engine.far(id, from, &data, lab.now, &mut output);
            prop_assert!(output.is_empty());
            lab.everything_through(id);
            prop_assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        }
    }
}
