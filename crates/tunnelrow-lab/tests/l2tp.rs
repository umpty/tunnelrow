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
    use tunnelrow_core::kind::{Answer, Known, News, Purpose, Question};
    use tunnelrow_core::l2tp::{Device, L2tp};
    use tunnelrow_core::packet::{self, Kind};
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::{Kind as VpnKind, Offer, Profile, SecretText, Secrets};
    use tunnelrow_core::settings::Settings;
    use tunnelrow_core::text::Name;
    use tunnelrow_core::wireguard;
    use tunnelrow_ipsec::wire::{self, Header};
    use tunnelrow_lab::gateway::{Asks, Gateway, Knows, PASSWORD, SECRET, Said, USER, Wrong};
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
        /// Somebody on the way, who keeps the first agreement from the server and answers with this forgery.
        meddler: Option<u8>,
        /// Somebody on the way who sends back what we say, and how much was answered to that.
        mirror: Option<usize>,
    }

    fn settings() -> L2tp {
        L2tp {
            server: format!("{GATEWAY}:500").try_into().unwrap(),
            user: USER.to_owned(),
            local_name: None,
            old_ciphers: false,
            plain_password: false,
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

    /// Where a datagram came from, and what it says.
    fn opened(packet: &[u8]) -> (SocketAddr, Vec<u8>) {
        let parsed = packet::parse(packet).unwrap();
        let Some(Kind::Ports(from, _)) = packet::kind(packet, &parsed) else {
            panic!("a datagram")
        };
        let data = packet::datagram_data(packet, &parsed).unwrap().to_vec();
        (SocketAddr::new(parsed.source, from), data)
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
                meddler: None,
                mirror: None,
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
                Known::default(),
            );
            let id = self
                .engine
                .add(Box::new(device), everything(), via, 1500)
                .unwrap();
            self.wait(Duration::from_secs(2));
            id
        }

        /// One with another program next to it.
        fn beside(&mut self) -> Id {
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let texts = known(&SECRET, &PASSWORD);
            let known = Known::default();
            let device = Device::new(settings(), everything(), texts, server, local, 1500, known);
            self.engine
                .add(Box::new(device.beside()), everything(), None, 1500)
                .unwrap()
        }

        /// Another program came, or went.
        fn neighbour(&mut self, id: Id, is_here: bool) {
            let order = Order::Alone(!is_here);
            self.carry(vec![Output::Order { tunnel: id, order }]);
        }

        /// In a process of its own, as the service has it.
        fn apart(&mut self) -> Id {
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let texts = known(&SECRET, &PASSWORD);
            let known = Known::default();
            let device = Device::new(settings(), everything(), texts, server, local, 1500, known);
            let end = Apart::new(device.servers(), self.now);
            let id = self
                .engine
                .add(Box::new(end), everything(), None, 1500)
                .unwrap();
            self.apart = Some((id, device));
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
                        if to.ip().to_string() == GATEWAY {
                            assert!(matches!(to.port(), 500 | 4500), "{to}");
                            for secret in [&SECRET, &PASSWORD] {
                                let mut parts = data.windows(secret.len());
                                assert!(!parts.any(|part| part == secret.as_bytes()));
                            }
                        }
                        assert!(
                            data.len() + headers <= 1500,
                            "{} bytes on the wire",
                            data.len()
                        );
                        let ike = data.strip_prefix(&[0; 4]).unwrap_or(&data);
                        if let Some(answered) = self.mirror {
                            let mut more = Vec::new();
                            self.engine.far(tunnel, to, &data, self.now, &mut more);
                            self.mirror = Some(answered + more.len());
                        }
                        if let Some(kind) = self
                            .meddler
                            .filter(|kind| is_first(ike) && (*kind < 10 || ike[19] == 1))
                        {
                            let forged = forge(to, ike, kind % 10);
                            let mut more = Vec::new();
                            self.engine.far(tunnel, to, &forged, self.now, &mut more);
                            queue.extend(more);
                            continue;
                        }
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
                    Reply::Ready | Reply::Bye => {}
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
                let (from, data) = opened(&back);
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

        fn offers(&self) -> Vec<Offer> {
            let offer = |news: &News| match news {
                News::Offer(offer) => Some(offer.clone()),
                _ => None,
            };
            self.news.iter().filter_map(offer).collect()
        }

        fn told(&self, part: &str) -> bool {
            let has = |news: &News| matches!(news, News::Lost { reason: Some(reason) } if reason.contains(part));
            self.news.iter().any(has)
        }

        /// Everything that the machine sends when the server says this.
        fn hears(&mut self, id: Id, act: impl FnOnce(&mut Gateway) -> Said) -> usize {
            let mut sent = 0;
            for back in self.world.with_gateway(act) {
                let (from, data) = opened(&back);
                let mut output = Vec::new();
                self.engine.far(id, from, &data, self.now, &mut output);
                let far = |one: &&Output| matches!(one, Output::Far { .. });
                sent += output.iter().filter(far).count();
                self.carry(output);
            }
            sent
        }

        /// Why each question was asked.
        fn reasons(&self) -> Vec<String> {
            let reason = |news: &News| match news {
                News::Ask(Question::Text { reason, .. }) => reason.clone(),
                _ => None,
            };
            self.news.iter().filter_map(reason).collect()
        }

        fn logins(&mut self) -> Vec<Asks> {
            let mut logins = Vec::new();
            self.change(|gateway| logins = std::mem::take(&mut gateway.logins));
            logins
        }

        /// The same VPN from its start, as after a change of the network or a restart.
        fn start_again(&mut self, id: Id, settings: L2tp, known: &Known) -> Id {
            self.engine.remove(id);
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let texts = super::l2tp::known(&SECRET, &PASSWORD);
            let device = Device::new(
                settings,
                everything(),
                texts,
                server,
                local,
                1500,
                known.clone(),
            );
            let id = self.engine.add(Box::new(device), everything(), None, 1500);
            self.wait(Duration::from_secs(8));
            id.unwrap()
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
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        let Some(offer) = lab.offers().last().cloned() else {
            panic!("{:?}", lab.news)
        };
        assert!(!lab.engine.unproven(id));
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
        lab.answer(id, answer(&SECRET));
        assert_eq!(lab.asks(), Some(Purpose::Password));
        assert_eq!(lab.state(id), State::Asks);
        lab.answer(id, answer(&PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_wrong_password_is_never_tried_again() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer(&SECRET));
        lab.answer(id, answer("wrong"));
        assert!(lab.news.contains(&News::Refused(Purpose::Password)));
        assert_eq!(lab.asks(), Some(Purpose::Password));
        let before = lab.world.wire.clone();
        lab.wait(Duration::from_mins(5));
        lab.engine.renew();
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.world.wire, before);
        lab.answer(id, answer(&PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_wrong_secret_is_asked_again() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer("wrong"));
        lab.answer(id, answer(&PASSWORD));
        assert_eq!(lab.state(id), State::Connecting);
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        lab.answer(id, answer(&SECRET));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn it_runs_through_another_vpn_and_carries_one() {
        let mut lab = Lab::new();
        let outer = lab.wireguard(None);
        let inner = lab.add(known(&SECRET, &PASSWORD), Some(outer));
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
        let outer = lab.add(known(&SECRET, &PASSWORD), None);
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
        let id = lab.add(known(&SECRET, &PASSWORD), None);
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
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.everything_through(id);
        for hour in 0..24 {
            lab.wait(Duration::from_hours(1));
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes(), "hour {hour}");
            let agreed = lab.engine.health(id, lab.now).unwrap().agreed.unwrap();
            assert!(agreed < Duration::from_hours(1), "{agreed:?}");
        }
        assert_eq!(lab.offers().len(), 1);
    }

    #[test]
    fn it_connects_again_while_the_server_holds_the_old_tunnel() {
        let mut lab = Lab::new();
        for _ in 0..2 {
            let id = lab.add(known(&SECRET, &PASSWORD), None);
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
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.asks(), Some(Purpose::Password));
        assert!(!lab.news.contains(&News::Refused(Purpose::Password)));
        assert!(
            lab.reasons()
                .iter()
                .any(|reason| reason.contains("may still hold"))
        );
        assert!(lab.news.contains(&News::Doubted(Purpose::Password)));
        let before = lab.world.wire.clone();
        lab.wait(Duration::from_mins(5));
        lab.engine.renew();
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.world.wire, before);
        lab.answer(id, answer(&PASSWORD));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_that_takes_only_the_usual_port_gets_it_when_that_is_free() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.strict = true);
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        // Neither the secret nor the ciphers are wrong, and nobody is told or asked anything.
        assert_eq!(lab.state(id), State::Up);
        assert!(
            !lab.news
                .iter()
                .any(|news| matches!(news, News::Lost { .. } | News::Ask(_)))
        );
        lab.change(|gateway| assert!(gateway.ports.contains(&1701)));
        // It is remembered.
        lab.change(|gateway| gateway.ports.clear());
        lab.says(id, |gateway| gateway.delete(false));
        lab.wait(Duration::from_secs(10));
        assert_eq!(lab.state(id), State::Up);
        lab.change(|gateway| assert_eq!(gateway.ports, [1701].into()));
    }

    #[test]
    fn nothing_that_belongs_to_another_program_is_touched() {
        for strict in [false, true] {
            let mut lab = Lab::new();
            lab.change(|gateway| gateway.strict = strict);
            let id = lab.beside();
            for _ in 0..3 {
                lab.wait(Duration::from_secs(40));
                assert_eq!(lab.state(id) == State::Up, !strict);
                lab.world.power(GATEWAY, false);
                lab.wait(Duration::from_secs(60));
                lab.world.power(GATEWAY, true);
            }
            assert_eq!(lab.told("another VPN on this machine"), strict);
            lab.change(|gateway| {
                // The usual port is that of the system.
                assert!(!gateway.ports.is_empty() && !gateway.ports.contains(&1701));
                assert_eq!(gateway.first_contacts, 0);
            });
        }
        // Nor when nobody else is known.
        let mut lab = Lab::new();
        lab.add(known(&SECRET, &PASSWORD), None);
        lab.change(|gateway| {
            assert_eq!(gateway.first_contacts, 0);
            assert!(!gateway.ports.contains(&1701));
        });
    }

    #[test]
    fn a_server_that_ends_it_is_quoted() {
        type Act = fn(&mut Gateway) -> Said;
        for (act, words) in [
            (
                (|gateway| gateway.hangs_up(false, &[0, 6])) as Act,
                "ended the tunnel (L2TP, code 6) because it shuts down",
            ),
            (
                |gateway| gateway.hangs_up(true, b"\0\x02\0\x04one \x1b[31m is there"),
                "ended the call (L2TP, code 2, error 4) because of an error and says \"one is there\"",
            ),
            (
                |gateway| gateway.says(0xc021, 5, 9, b"too many"),
                "ended the connection (PPP) and says \"too many\"",
            ),
            (|gateway| gateway.delete(false), "(IPsec, ESP)"),
        ] {
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            lab.hears(id, act);
            lab.wait(Duration::from_millis(200));
            assert!(lab.told(words), "{words}: {:?}", lab.news);
        }
        // The keys for the packets go on without the agreement, so both have to go.
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.hears(id, |gateway| gateway.delete(true));
        assert!(!lab.told("IKE"));
    }

    #[test]
    fn a_goodbye_goes_through_every_layer_in_its_order() {
        for loses in [0, 2] {
            let mut lab = Lab::new();
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let texts = known(&SECRET, &PASSWORD);
            let known = Known::default();
            let device = Device::new(settings(), everything(), texts, server, local, 1500, known);
            let end = Apart::new(device.servers(), lab.now);
            let id = lab
                .engine
                .add(Box::new(end), everything(), None, 1500)
                .unwrap();
            lab.apart = Some((id, device));
            lab.wait(Duration::from_secs(2));
            assert_eq!(lab.state(id), State::Up);
            lab.change(|gateway| {
                gateway.told.clear();
                gateway.loses = loses;
            });
            lab.carry(vec![Output::Order {
                tunnel: id,
                order: Order::Leave,
            }]);
            let began = lab.now;
            loop {
                let (_, device) = lab.apart.as_mut().unwrap();
                let mut actions = Vec::new();
                let done = device.leave(lab.now, &mut actions);
                let output = lab.replies(actions);
                lab.carry(output);
                if done {
                    break;
                }
                lab.now += Duration::from_millis(20);
            }
            // The call and the tunnel, also when they got lost the first time. PPP needs no second word.
            lab.change(|gateway| assert_eq!(gateway.told, [0, 14, 4]));
            let took = lab.now - began;
            let most = if loses == 0 { 100 } else { 700 };
            assert!(took <= Duration::from_millis(most), "{took:?}");
        }
    }

    #[test]
    fn a_server_from_before_the_rfc_works_too() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.draft = true);
        let id = lab.add(known(&SECRET, &PASSWORD), None);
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
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        for _ in 0..10 {
            lab.wait(Duration::from_mins(1));
            let agreed = lab.engine.health(id, lab.now).unwrap().agreed.unwrap();
            assert!(agreed < Duration::from_secs(300), "{agreed:?}");
        }
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn numbers_at_their_ends_do_no_harm() {
        for life in [0, 1, u32::MAX] {
            let mut lab = Lab::new();
            lab.change(|gateway| gateway.life = Some(life));
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            lab.everything_through(id);
            for second in 0..60 {
                lab.wait(Duration::from_secs(1));
                assert_eq!(
                    lab.ask(b"who").unwrap(),
                    GATEWAY.as_bytes(),
                    "{life} {second}"
                );
            }
            // New keys every few seconds, and not more often than that.
            let sent: u64 = lab.world.wire.values().sum();
            assert!(sent < 400, "{life} {sent}");
        }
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
        let texts = known(&SECRET, &PASSWORD);
        let (to, from) = (SERVER6.parse().unwrap(), MACHINE6.parse().unwrap());
        let device = Device::new(
            server,
            everything(),
            texts,
            to,
            from,
            1500,
            Known::default(),
        );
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
            let texts = known(&SECRET, &PASSWORD);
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
            let id = lab.add_with(named, known(&SECRET, &PASSWORD), None);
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
            let texts = known(&SECRET, &PASSWORD);
            let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
            let device = Device::new(
                settings(),
                everything(),
                texts,
                server,
                local,
                1500,
                Known::default(),
            );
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
            let mut deletes = 0;
            for step in 1.. {
                let (_, device) = lab.apart.as_mut().unwrap();
                let mut actions = Vec::new();
                let done = device.leave(lab.now, &mut actions);
                let sent = |action: &&Action| matches!(action, Action::Send { .. });
                deletes = actions.iter().filter(sent).count();
                let output = lab.replies(actions);
                lab.carry(output);
                if done {
                    break;
                }
                assert!(step < 5);
                lab.now += Duration::from_millis(20);
            }
            assert_eq!(deletes, 4);
            lab.apart = None;
            lab.engine.remove(id);
            // The next one comes when the server has let go.
            lab.change(Gateway::lets_go);
        }
    }

    #[test]
    fn a_goodbye_ends_without_an_answer_too() {
        let mut lab = Lab::new();
        let texts = known(&SECRET, &PASSWORD);
        let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
        let mut device = Device::new(
            settings(),
            everything(),
            texts,
            server,
            local,
            1500,
            Known::default(),
        );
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
        // The call, the tunnel, and the keys twice.
        assert_eq!(actions.len(), 6);
    }

    #[test]
    fn it_says_goodbye() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let mut output = Vec::new();
        lab.engine.close(id, lab.now, &mut output);
        // The rest comes with `leave`, one after the other.
        assert_eq!(output.len(), 1);
        assert_eq!(lab.state(id), State::Ended);
    }

    #[test]
    fn a_server_may_ask_for_new_keys_and_whether_we_are_there() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.everything_through(id);
        for _ in 0..5 {
            lab.says(id, Gateway::new_keys);
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
            lab.says(id, |gateway| gateway.are_you_there(1));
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
            let id = lab.add(known(&SECRET, &PASSWORD), None);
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
        lab.change(|gateway| gateway.knows(Knows::Old));
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer(&SECRET));
        lab.answer(id, answer(&PASSWORD));
        assert_eq!(lab.state(id), State::Lost);
        // Anybody on the way can say this, so it is tried again, and said.
        lab.wait(Duration::from_mins(5));
        assert_eq!(lab.state(id), State::Lost);
        assert!(lab.told("ciphers"));

        let old = L2tp {
            old_ciphers: true,
            ..settings()
        };
        let id = lab.add_with(old, known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        assert!(lab.engine.weak(id));
        lab.everything_through(id);
        let most = usize::from(lab.engine.mtu(id).unwrap()) - 28;
        assert_eq!(lab.ask(&vec![b'x'; most]).unwrap(), GATEWAY.as_bytes());
    }

    #[test]
    fn a_server_that_starts_and_knows_nothing_yet_is_not_the_end() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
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
        let id = lab.add(known("the one from before", &PASSWORD), None);
        lab.wait(Duration::from_secs(30));
        assert_eq!(lab.asks(), None);
        lab.wait(Duration::from_mins(3));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        assert!(!lab.news.contains(&News::Refused(Purpose::SharedSecret)));
        lab.answer(id, answer(&SECRET));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_refusal_that_nobody_proved_is_not_the_end() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.refuses = Some(29));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_secs(5));
        assert_eq!(lab.state(id), State::Lost);
        assert!(lab.told("29"), "{:?}", lab.news);
        lab.change(|gateway| gateway.refuses = None);
        lab.wait(Duration::from_secs(40));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_cannot_take_what_belongs_to_another_vpn() {
        let mut lab = Lab::new();
        let other = lab.wireguard(None);
        // The address of a host and the DNS server of the other one.
        lab.change(|gateway| {
            gateway.address = HOST.parse().unwrap();
            gateway.dns = "10.9.0.53".parse().unwrap();
        });
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        let offer = lab.offers().pop().unwrap();
        assert_eq!(offer.addresses, [HOST.parse::<IpAddr>().unwrap()]);
        let promised = Offer {
            addresses: offer.addresses.clone(),
            dns: offer.dns.clone(),
            mtu: offer.mtu,
            ..everything()
        };
        assert_eq!(offer, promised, "networks and domains are up to the user");
        lab.everything_through(other);
        assert_eq!(lab.ask(b"who").unwrap(), WIREGUARD.as_bytes());
    }

    #[test]
    fn a_server_that_names_no_dns_any_more_changes_nothing() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let before = lab.offers().pop().unwrap();
        lab.change(|gateway| gateway.dns = Ipv4Addr::UNSPECIFIED);
        lab.says(id, |gateway| gateway.delete(false));
        lab.wait(Duration::from_secs(10));
        assert_eq!(lab.state(id), State::Up);
        let mut offer = lab.offers().pop().unwrap();
        assert_eq!(offer.dns.len(), 0);
        // The service does this with every offer, and knows the one from before after a restart as well.
        assert!(offer.hold_dns(&before));
        assert_eq!(offer, before);
        let mut other = Offer {
            dns: vec!["10.2.0.9".parse().unwrap()],
            ..before.clone()
        };
        assert!(!other.hold_dns(&before) && other.dns != before.dns);
        assert!(!Offer::default().hold_dns(&Offer::default()));
    }

    #[test]
    fn a_server_that_talks_without_end_gets_one_answer_each_time() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.hears(id, |gateway| gateway.are_you_there(60)), 1);
        for (protocol, code) in [(0xc021, 9), (0x8057, 1), (0xc023, 3)] {
            for id_of_message in 0..200 {
                let sent = lab.hears(id, |gateway| {
                    gateway.says(protocol, code, id_of_message, &[16; 17])
                });
                assert!(sent <= 1, "{protocol:x}");
            }
        }
        assert_eq!(lab.state(id), State::Up);
        // Nothing waits for a connection that is not there.
        lab.world.power(GATEWAY, false);
        lab.wait(Duration::from_mins(2));
        lab.everything_through(id);
        let before: u64 = lab.world.wire.values().sum();
        for _ in 0..1000 {
            assert_eq!(lab.ask(&[b'x'; 1000]), None);
        }
        assert_eq!(lab.world.wire.values().sum::<u64>(), before);

        // A question about the password gets one answer as well.
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        for number in 0..200 {
            let mut output = Vec::new();
            for back in lab
                .world
                .with_gateway(|gateway| gateway.says(0xc223, 1, number, &[16; 17]))
            {
                let (from, data) = opened(&back);
                lab.engine.far(id, from, &data, lab.now, &mut output);
            }
            assert_eq!(output.len(), 1);
        }
    }

    #[test]
    fn a_server_that_starts_over_without_end_is_left_alone() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        for round in 0_u8..200 {
            // The same address is no news, and another one only a few times.
            if round >= 3 {
                lab.change(|gateway| gateway.address = Ipv4Addr::new(10, 2, 0, round));
            }
            lab.hears(id, |gateway| {
                gateway.says(0x8021, 1, round, &[3, 6, 10, 255, 255, 0])
            });
        }
        assert!(lab.told("again and again"));
        let offers = lab.offers().len();
        assert!((2..7).contains(&offers), "{offers}");
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.offers().len(), offers);
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.state(id), State::Up);
    }

    /// True for a message of the first agreement.
    fn is_first(sent: &[u8]) -> bool {
        sent.len() > 28 && sent[18] == 2
    }

    /// What somebody on the way could answer to a message of the first agreement.
    fn forge(to: SocketAddr, sent: &[u8], kind: u8) -> Vec<u8> {
        let refusal = |code: u8| [&[0, 0, 0, 1][..], &[1, 0, 0, code]].concat();
        let (exchange, payloads) = match kind {
            0 => (5, vec![(11, refusal(14))]),
            1 => (5, vec![(11, refusal(24))]),
            2 => (2, vec![(1, vec![0; 8])]),
            // An answer of aggressive mode.
            3 => (4, vec![(4, vec![7; 256]), (10, vec![1; 16])]),
            _ => (2, vec![(4, vec![7; 256]), (10, vec![1; 16])]),
        };
        let theirs: [u8; 8] = sent[8..16].try_into().unwrap();
        let header = Header {
            ours: sent[..8].try_into().unwrap(),
            theirs: if theirs == [0; 8] { [9; 8] } else { theirs },
            next: payloads[0].0,
            version: 0x10,
            exchange,
            flags: 0,
            message: 0,
        };
        // On the shared port four zeros tell this from ESP.
        let mark = if to.port() == 4500 { 4 } else { 0 };
        [vec![0; mark], header.message(&wire::build(&payloads))].concat()
    }

    /// A first connection in which the message with this number gets a forged answer before the right one.
    fn meddled(step: usize, kind: u8) -> (State, Vec<News>) {
        let mut lab = Lab::new();
        let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
        let nothing = BTreeMap::new();
        let mut device = Device::new(
            settings(),
            everything(),
            nothing,
            server,
            local,
            1500,
            Known::default(),
        );
        let mut actions = Vec::new();
        device.tick(lab.now, &mut actions);
        for said in [&SECRET, &PASSWORD] {
            device.answer(answer(said), lab.now, &mut actions);
        }
        actions.clear();
        let mut seen = 0;
        for _ in 0..600 {
            let mut back = Vec::new();
            for action in std::mem::take(&mut actions) {
                match action {
                    Action::Send { to, data } => {
                        let sent = data.strip_prefix(&[0; 4]).unwrap_or(&data);
                        if is_first(sent) {
                            back.extend((seen == step).then(|| (to, forge(to, sent, kind))));
                            seen += 1;
                        }
                        let packet = packet::datagram(SocketAddr::new(local, PORT), to, &data);
                        let came = lab.world.take(packet.unwrap());
                        back.extend(came.iter().map(|packet| opened(packet)));
                    }
                    Action::Tell(news) => lab.news.push(news),
                    other => panic!("{other:?}"),
                }
            }
            for (from, data) in back {
                device.inbound(&data, from, lab.now, &mut actions);
            }
            if actions.is_empty() {
                lab.now += Duration::from_millis(200);
                device.tick(lab.now, &mut actions);
            }
        }
        assert!(seen > step);
        (device.health(lab.now).state, lab.news)
    }

    fn old() -> L2tp {
        L2tp {
            old_ciphers: true,
            ..settings()
        }
    }

    #[test]
    fn a_server_that_prefers_old_ciphers_gets_new_ones() {
        // Also when it slept through the first offers.
        for sleeps in 0..8 {
            let mut lab = Lab::new();
            lab.change(|gateway| {
                gateway.knows(Knows::Both);
                gateway.sleeps = sleeps;
            });
            let id = lab.add_with(old(), known(&SECRET, &PASSWORD), None);
            lab.wait(Duration::from_secs(30));
            assert_eq!(lab.state(id), State::Up, "{sleeps}");
            assert!(!lab.engine.weak(id), "{sleeps}");
            if sleeps < 3 {
                lab.change(|gateway| assert_eq!(gateway.offers_of_old, 0, "{sleeps}"));
            }
        }
    }

    #[test]
    fn a_server_that_knows_only_old_ciphers_and_does_not_say_so_works() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows(Knows::OldInSilence));
        let id = lab.add_with(old(), known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_secs(25));
        assert_eq!(lab.state(id), State::Up);
        assert!(lab.engine.weak(id));
        lab.everything_through(id);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
    }

    /// The first message without everything but the old ciphers.
    fn only_old(sent: &[u8]) -> Option<Vec<u8>> {
        let (header, body) = wire::open(sent)?;
        let payloads = wire::chain(header.next, body)?;
        let mut proposal = wire::proposals(payloads.first()?.body)?.pop()?;
        proposal.transforms.retain(|one| one.get(1) == Some(5));
        let mut all = vec![(1, wire::write_proposal(&proposal))];
        all.extend(
            payloads[1..]
                .iter()
                .map(|one| (one.kind, one.body.to_vec())),
        );
        (!proposal.transforms.is_empty()).then(|| header.message(&wire::build(&all)))
    }

    #[test]
    fn nobody_on_the_way_can_take_the_new_ciphers_out() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows(Knows::Both));
        let (server, local) = (GATEWAY.parse().unwrap(), MACHINE.parse().unwrap());
        let texts = known(&SECRET, &PASSWORD);
        let mut device = Device::new(
            old(),
            everything(),
            texts,
            server,
            local,
            1500,
            Known::default(),
        );
        let mut actions = Vec::new();
        let mut changed = 0;
        for _ in 0..600 {
            lab.now += Duration::from_millis(200);
            device.tick(lab.now, &mut actions);
            while !actions.is_empty() {
                for action in std::mem::take(&mut actions) {
                    let Action::Send { to, data } = action else {
                        continue;
                    };
                    let first = to.port() == 500 && data[8..16] == [0; 8];
                    let data = match only_old(&data).filter(|_| first) {
                        Some(less) => {
                            changed += 1;
                            less
                        }
                        // An offer without old ciphers does not arrive.
                        None if first => continue,
                        None => data,
                    };
                    let packet = packet::datagram(SocketAddr::new(local, PORT), to, &data);
                    for one in lab.world.take(packet.unwrap()) {
                        let (from, data) = opened(&one);
                        device.inbound(&data, from, lab.now, &mut actions);
                    }
                }
            }
            assert_ne!(device.health(lab.now).state, State::Up);
        }
        assert!(changed > 0);
    }

    #[test]
    fn one_forged_message_ends_nothing() {
        for step in 0..3 {
            for kind in 0..5 {
                let (state, news) = meddled(step, kind);
                assert_eq!(state, State::Up, "{step} {kind} {news:?}");
                if kind == 3 {
                    // Aggressive mode is not even heard.
                    let lost = |news: &News| matches!(news, News::Lost { .. });
                    assert!(!news.iter().any(lost), "{step} {news:?}");
                }
            }
        }
    }

    /// A datagram again and again, at the machine.
    fn again(lab: &mut Lab, id: Id, from: SocketAddr, data: &[u8]) -> usize {
        let mut output = Vec::new();
        lab.engine.far(id, from, data, lab.now, &mut output);
        let count = output.len();
        lab.carry(output);
        count
    }

    fn from_gateway() -> SocketAddr {
        SocketAddr::new(GATEWAY.parse().unwrap(), 4500)
    }

    fn with_wrong(wrong: Option<Wrong>) -> Lab {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.wrong = wrong);
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_mins(4));
        let up = wrong.is_none();
        assert_eq!(lab.state(id) == State::Up, up, "{wrong:?}");
        assert_eq!(lab.offers().len(), usize::from(up), "{wrong:?}");
        lab.change(|gateway| gateway.wrong = None);
        lab.wait(Duration::from_mins(2));
        assert_eq!(lab.state(id), State::Up, "{wrong:?}");
        lab
    }

    #[test]
    fn a_server_with_one_thing_wrong_is_not_connected_to() {
        with_wrong(None);
        for wrong in [
            Wrong::Group,
            Wrong::NoUdp,
            Wrong::Nonce,
            Wrong::LongNonce,
            Wrong::EspNonce,
            Wrong::Proof,
            Wrong::Check,
            Wrong::Port,
            Wrong::Protocol,
            Wrong::Nothing,
            Wrong::Mode,
            Wrong::Number,
            Wrong::From,
            Wrong::To,
            Wrong::OldIke,
            Wrong::OldEsp,
            Wrong::Answer,
        ] {
            with_wrong(Some(wrong));
        }
    }

    #[test]
    fn what_does_not_prove_to_be_from_the_server_changes_nothing() {
        for wrong in [Wrong::Check, Wrong::Open] {
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            lab.change(|gateway| gateway.wrong = Some(wrong));
            for everything in [true, false] {
                assert_eq!(lab.hears(id, |gateway| gateway.delete(everything)), 0);
            }
            assert_eq!(lab.hears(id, |gateway| gateway.are_you_there(1)), 0);
            assert_eq!(lab.state(id), State::Up);
            lab.everything_through(id);
            assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
        }
        // New keys for a port that we do not use.
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.change(|gateway| gateway.wrong = Some(Wrong::Port));
        assert_eq!(lab.hears(id, Gateway::new_keys), 0);
        lab.change(|gateway| gateway.wrong = None);
        assert_eq!(lab.hears(id, Gateway::new_keys), 1);
    }

    #[test]
    fn a_message_counts_once_and_only_from_the_server() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let came = lab.world.with_gateway(|gateway| gateway.are_you_there(1));
        let (from, data) = opened(&came[0]);
        for other in ["203.0.115.1:4501", "203.0.115.2:4500"] {
            assert_eq!(again(&mut lab, id, other.parse().unwrap(), &data), 0);
        }
        assert_eq!(again(&mut lab, id, from, &data), 1);
        assert_eq!(again(&mut lab, id, from, &data), 0);
        // The question for new keys is answered in the same way when it is repeated, and is no question later on.
        let came = lab.world.with_gateway(Gateway::new_keys);
        let (from, data) = opened(&came[0]);
        assert_eq!(again(&mut lab, id, from, &data), 1);
        for _ in 0..8 {
            lab.says(id, Gateway::new_keys);
        }
        assert_eq!(again(&mut lab, id, from, &data), 0);
    }

    #[test]
    fn numbers_of_messages_run_out_and_start_with_a_new_agreement() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let mut answered = 0;
        for _ in 0..17_000 {
            answered += lab.hears(id, |gateway| gateway.are_you_there(1));
        }
        assert!((8_000..8_200).contains(&answered), "{answered}");
        lab.wait(Duration::from_secs(5));
        assert_eq!(lab.hears(id, |gateway| gateway.are_you_there(1)), 1);
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_dead_server_does_not_look_alive() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let came = lab.world.with_gateway(|gateway| gateway.are_you_there(1));
        let (from, recorded) = opened(&came[0]);
        assert_eq!(again(&mut lab, id, from, &recorded), 1);
        lab.world.power(GATEWAY, false);
        lab.mirror = Some(0);
        let mut lost = None;
        for second in 0..90 {
            assert_eq!(again(&mut lab, id, from, &recorded), 0);
            // Right in everything but the number that was asked.
            for number in [0, 9, second] {
                assert_eq!(lab.hears(id, |gateway| gateway.i_am(number)), 0);
            }
            if lab.state(id) != State::Up {
                lost.get_or_insert(second);
            }
            lab.wait(Duration::from_secs(1));
        }
        assert!(lost.is_some_and(|second| second < 45), "{lost:?}");
        assert_eq!(lab.mirror, Some(0));
    }

    #[test]
    fn old_keys_open_what_was_under_way_and_nothing_later() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        let inner = packet::datagram(
            format!("{HOST}:9").parse().unwrap(),
            "10.2.0.2:9".parse().unwrap(),
            b"x",
        );
        let inner = inner.unwrap();
        let sealed: Vec<Vec<u8>> = (0..2)
            .map(|_| opened(&lab.world.with_gateway(|gateway| gateway.enter(&inner))[0]).1)
            .collect();
        lab.says(id, Gateway::new_keys);
        let received = |lab: &Lab| lab.engine.traffic(id).unwrap().received;
        let before = received(&lab);
        again(&mut lab, id, from_gateway(), &sealed[0]);
        assert_eq!(received(&lab), before + inner.len() as u64);
        again(&mut lab, id, from_gateway(), &sealed[0]);
        lab.wait(Duration::from_secs(31));
        again(&mut lab, id, from_gateway(), &sealed[1]);
        assert_eq!(received(&lab), before + inner.len() as u64);
    }

    #[test]
    fn a_refusal_that_is_repeated_all_the_time_decides_nothing() {
        // As long as somebody on the way answers for the server, whatever they say.
        for kind in 0..4 {
            for proven in [false, true] {
                let mut lab = Lab::new();
                let texts = if proven {
                    known(&SECRET, &PASSWORD)
                } else {
                    BTreeMap::new()
                };
                let id = lab.add(texts, None);
                for said in [&SECRET, &PASSWORD].iter().filter(|_| !proven) {
                    let mut output = Vec::new();
                    lab.engine.answer(id, answer(said), lab.now, &mut output);
                    lab.carry(output);
                }
                lab.meddler = Some(kind);
                // One that is connected already has to start again.
                lab.world.power(GATEWAY, false);
                lab.wait(Duration::from_mins(2));
                lab.world.power(GATEWAY, true);
                lab.wait(Duration::from_mins(10));
                assert_eq!(lab.state(id), State::Lost, "{kind} {proven} {:?}", lab.news);
                assert!(
                    !lab.news
                        .iter()
                        .any(|news| matches!(news, News::Ended { .. }))
                );
                let asks = lab.news.iter().filter(|news| matches!(news, News::Ask(_)));
                assert_eq!(asks.count(), if proven { 0 } else { 2 });
                lab.meddler = None;
                lab.wait(Duration::from_mins(1));
                assert_eq!(lab.state(id), State::Up, "{kind} {proven}");
            }
        }
    }

    #[test]
    fn a_refusal_after_our_proof_is_not_heard() {
        for kind in [10, 11] {
            let mut lab = Lab::new();
            let id = lab.add(BTreeMap::new(), None);
            for said in [&SECRET, &PASSWORD] {
                let mut output = Vec::new();
                lab.engine.answer(id, answer(said), lab.now, &mut output);
                lab.carry(output);
            }
            let asked = lab.news.len();
            lab.meddler = Some(kind);
            lab.wait(Duration::from_secs(5));
            assert_eq!(lab.state(id), State::Connecting);
            assert_eq!(lab.news.len(), asked, "{:?}", lab.news);
            lab.meddler = None;
            lab.wait(Duration::from_secs(6));
            assert_eq!(lab.state(id), State::Up);
        }
    }

    #[test]
    fn silence_after_the_proof_is_asked_about_and_ends_nothing_that_worked() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.change(|gateway| gateway.wrong = Some(Wrong::Proof));
        lab.world.power(GATEWAY, false);
        lab.wait(Duration::from_mins(1));
        lab.world.power(GATEWAY, true);
        lab.wait(Duration::from_mins(5));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        assert_eq!(lab.state(id), State::Asks);
        // Nobody answers, and it comes back with what it has.
        lab.change(|gateway| gateway.wrong = None);
        lab.wait(Duration::from_mins(1));
        assert_eq!(lab.state(id), State::Up);
        lab.everything_through(id);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
    }

    #[test]
    fn another_program_can_come_and_go() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.strict = true);
        let id = lab.apart();
        assert_eq!(lab.state(id), State::Up);
        assert!(lab.engine.is_usual(id));
        lab.neighbour(id, true);
        lab.wait(Duration::from_secs(10));
        // What stands is not given up, and the state says which port it has.
        assert!(lab.engine.is_usual(id));
        // Once it breaks, the port belongs to the other one.
        lab.change(|gateway| gateway.ports.clear());
        lab.says(id, |gateway| gateway.delete(false));
        lab.wait(Duration::from_mins(10));
        assert_eq!(lab.state(id), State::Lost);
        assert!(!lab.engine.is_usual(id));
        assert!(lab.told("Stop that one first, and this one goes on by itself"));
        lab.change(|gateway| assert!(!gateway.ports.contains(&1701)));
        // It goes on as soon as the other one is gone, however long it waited before.
        for more in [0, 7, 14, 21] {
            lab.neighbour(id, false);
            lab.wait(Duration::from_secs(3));
            assert_eq!(lab.state(id), State::Up, "{more}");
            lab.neighbour(id, true);
            lab.says(id, |gateway| gateway.delete(false));
            lab.wait(Duration::from_secs(300 + more));
            assert_eq!(lab.state(id), State::Lost);
        }
        lab.neighbour(id, false);
        lab.wait(Duration::from_secs(3));
        // The answers went to the other one for a while, and nobody said so.
        lab.neighbour(id, true);
        lab.world.power(GATEWAY, false);
        lab.wait(Duration::from_mins(3));
        lab.world.power(GATEWAY, true);
        lab.neighbour(id, false);
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_server_that_takes_every_port_keeps_ours_whoever_comes() {
        let mut lab = Lab::new();
        let id = lab.apart();
        for is_here in [true, false, true] {
            lab.neighbour(id, is_here);
            lab.wait(Duration::from_secs(30));
            assert_eq!(lab.state(id), State::Up);
            assert!(!lab.engine.is_usual(id));
        }
        assert!(
            !lab.news
                .iter()
                .any(|news| matches!(news, News::Lost { .. }))
        );
        lab.change(|gateway| assert!(!gateway.ports.contains(&1701)));
    }

    #[test]
    fn a_server_that_still_holds_the_usual_port_is_asked_slowly() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.strict = true);
        let id = lab.apart();
        assert!(lab.engine.is_usual(id));
        // It gives everything from there to the tunnel from before, and still refuses other ports.
        lab.change(|gateway| (gateway.loses, gateway.starts) = (u32::MAX, 0));
        lab.says(id, |gateway| gateway.delete(false));
        for _ in 0..600 {
            lab.wait(Duration::from_secs(1));
            // Agreeing on keys for that port is not yet a connection.
            assert!(!lab.engine.is_usual(id));
        }
        lab.change(|gateway| assert!((5..=30).contains(&gateway.starts), "{}", gateway.starts));
        lab.change(|gateway| gateway.loses = 0);
        lab.wait(Duration::from_secs(40));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_failure_of_another_kind_does_not_bind_to_the_usual_port() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows_for_esp(Knows::Old));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_mins(1));
        assert_ne!(lab.state(id), State::Up);
        lab.change(|gateway| gateway.knows_for_esp(Knows::New));
        lab.change(|gateway| gateway.ports.clear());
        lab.wait(Duration::from_mins(3));
        assert_eq!(lab.state(id), State::Up);
        assert!(!lab.engine.is_usual(id));
        lab.change(|gateway| assert!(!gateway.ports.contains(&1701)));
    }

    #[test]
    fn old_ciphers_are_the_reason_also_beside_another_program() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows_for_esp(Knows::Old));
        let id = lab.beside();
        lab.wait(Duration::from_mins(1));
        assert_ne!(lab.state(id), State::Up);
        assert!(lab.told("none of the ciphers"), "{:?}", lab.news);
    }

    #[test]
    fn esp_gets_new_ciphers_whenever_the_server_has_them() {
        for sleeps in 0..8 {
            for old_ike in [false, true] {
                let mut lab = Lab::new();
                lab.change(|gateway| {
                    if old_ike {
                        gateway.knows(Knows::Old);
                    }
                    gateway.knows_for_esp(Knows::Both);
                    gateway.esp_sleeps = sleeps;
                });
                let id = lab.add_with(old(), known(&SECRET, &PASSWORD), None);
                lab.wait(Duration::from_mins(2));
                assert_eq!(lab.state(id), State::Up, "{sleeps} {old_ike}");
                assert_eq!(lab.engine.weak(id), old_ike);
                lab.change(|gateway| {
                    assert!(!gateway.uses_old_for_esp(), "{sleeps} {old_ike}");
                    // Under new ciphers silence is no reason to offer old ones.
                    assert!(old_ike || gateway.offers_of_old == 0);
                });
            }
        }
        // A server that says that it has nothing else gets the old one, and that is told.
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows_for_esp(Knows::Old));
        let id = lab.add_with(old(), known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.state(id), State::Up);
        assert!(lab.engine.weak(id));
        // And not without permission.
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.knows_for_esp(Knows::Old));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_mins(1));
        assert_ne!(lab.state(id), State::Up);
        lab.change(|gateway| assert_eq!(gateway.offers_of_old, 0));
        // Another reason says nothing about ciphers.
        let mut lab = Lab::new();
        lab.change(|gateway| {
            gateway.knows_for_esp(Knows::Old);
            gateway.wrong = Some(Wrong::Reason);
        });
        let id = lab.add_with(old(), known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_mins(1));
        assert_ne!(lab.state(id), State::Up);
        lab.change(|gateway| assert_eq!(gateway.offers_of_old, 0));
        // Keys that the server asks for itself are no way around it.
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.change(Gateway::takes_old_esp);
        assert_eq!(lab.hears(id, Gateway::new_keys), 0);
    }

    #[test]
    fn what_a_server_proved_counts_at_every_start() {
        for asks in [Asks::Plain, Asks::Nothing] {
            // In the same connection.
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            assert!(lab.news.contains(&News::Mutual));
            assert_eq!(lab.logins(), [Asks::Microsoft]);
            lab.hears(id, |gateway| gateway.starts_over(asks));
            lab.wait(Duration::from_mins(2));
            assert_eq!(lab.state(id), State::Lost);
            assert!(lab.told("does not do that any more"));
            assert_eq!(lab.logins(), []);
            // At a new start, also when a plain password would be allowed.
            let proved = Known {
                mutual: true,
                ..Known::default()
            };
            let plain = L2tp {
                plain_password: true,
                ..settings()
            };
            let id = lab.start_again(id, plain, &proved);
            assert_eq!(lab.state(id), State::Lost);
            assert_eq!(lab.logins(), []);
            // One that takes both is asked for the better way.
            lab.change(|gateway| {
                gateway.asks = Asks::Both;
                gateway.lets_go();
            });
            lab.wait(Duration::from_mins(1));
            assert_eq!(lab.state(id), State::Up);
            assert_eq!(lab.logins(), [Asks::Microsoft]);
        }
    }

    #[test]
    fn a_server_that_proves_nothing_needs_permission() {
        for asks in [Asks::Plain, Asks::Nothing] {
            let mut lab = Lab::new();
            lab.change(|gateway| gateway.asks = asks);
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            lab.wait(Duration::from_mins(2));
            assert_eq!(lab.state(id), State::Lost);
            for part in ["switch it off", "--replace", "--plain-password"] {
                assert!(lab.told(part), "{part}");
            }
            assert_eq!(lab.logins(), []);
            let plain = L2tp {
                plain_password: true,
                ..settings()
            };
            lab.change(Gateway::lets_go);
            let id = lab.start_again(id, plain, &Known::default());
            assert_eq!(lab.state(id), State::Up);
            assert!(lab.engine.unproven(id));
            assert!(!lab.news.contains(&News::Mutual));
        }
    }

    #[test]
    fn a_refused_password_waits_for_the_user_at_every_start() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.password = Some("another".to_owned()));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        assert_eq!(lab.logins(), [Asks::Microsoft]);
        assert!(lab.news.contains(&News::Doubted(Purpose::Password)));
        let refused = Known {
            refused: [Purpose::Password].into(),
            ..Known::default()
        };
        let mut id = id;
        for _ in 0..3 {
            let before = lab.reasons().len();
            id = lab.start_again(id, settings(), &refused);
            assert_eq!(lab.asks(), Some(Purpose::Password));
            assert_eq!(lab.reasons().len(), before + 1);
            assert_eq!(lab.logins(), []);
        }
        lab.change(Gateway::lets_go);
        lab.answer(id, answer("another"));
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn a_question_that_comes_again_says_why() {
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        assert_eq!(lab.reasons(), [] as [String; 0]);
        lab.answer(id, answer("wrong"));
        lab.answer(id, answer(&PASSWORD));
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.asks(), Some(Purpose::SharedSecret));
        assert!(lab.reasons()[0].contains("shared secret"));
        lab.answer(id, answer(&SECRET));
        assert_eq!(lab.state(id), State::Up);
        let mut lab = Lab::new();
        let id = lab.add(BTreeMap::new(), None);
        lab.answer(id, answer(&SECRET));
        lab.answer(id, answer("wrong"));
        assert!(lab.reasons()[0].contains("the password"));
    }

    #[test]
    fn keys_end_when_their_time_is_over() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.life = Some(100));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.everything_through(id);
        // The server still carries packets, and makes no new keys.
        lab.change(|gateway| gateway.deaf = Some(()));
        let mut last = 0;
        for second in 0..150 {
            if lab.ask(b"who").is_some() {
                last = second;
            }
            lab.wait(Duration::from_secs(1));
        }
        assert!((90..=100).contains(&last), "{last}");
    }

    #[test]
    fn an_agreement_ends_when_its_time_is_over() {
        let mut lab = Lab::new();
        lab.change(|gateway| gateway.ike_life = Some(100));
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.change(|gateway| gateway.refuses = Some(29));
        lab.wait(Duration::from_secs(90));
        assert_eq!(lab.hears(id, Gateway::new_keys), 1);
        lab.wait(Duration::from_secs(20));
        assert_eq!(lab.hears(id, Gateway::new_keys), 0);
        assert_eq!(lab.hears(id, |gateway| gateway.are_you_there(1)), 0);
        // What it was made for goes on.
        lab.everything_through(id);
        assert_eq!(lab.ask(b"who").unwrap(), GATEWAY.as_bytes());
    }

    #[test]
    fn the_last_word_about_new_keys_has_to_be_right() {
        for wrong in [None, Some(Wrong::Check)] {
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            lab.wait(Duration::from_secs(10));
            lab.change(|gateway| gateway.wrong = wrong);
            assert_eq!(lab.hears(id, Gateway::new_keys), 1);
            let agreed = lab.engine.health(id, lab.now).unwrap().agreed.unwrap();
            assert_eq!(
                agreed < Duration::from_secs(5),
                wrong.is_none(),
                "{agreed:?}"
            );
        }
    }

    #[test]
    fn an_invitation_to_start_again_counts_once_in_a_while() {
        let mut lab = Lab::new();
        let id = lab.add(known(&SECRET, &PASSWORD), None);
        lab.wait(Duration::from_secs(30));
        let mut started = 0;
        for number in 0..300_u32 {
            let header = Header {
                ours: [[1; 4], number.to_be_bytes()].concat().try_into().unwrap(),
                theirs: [0; 8],
                next: 1,
                version: 0x10,
                exchange: 2,
                flags: 0,
                message: 0,
            };
            let data = header.message(&wire::build(&[(1, vec![0; 8])]));
            started += again(
                &mut lab,
                id,
                format!("{GATEWAY}:500").parse().unwrap(),
                &data,
            );
            lab.wait(Duration::from_millis(200));
        }
        // Each is a whole agreement in one minute.
        assert!((1..=4).contains(&started), "{started}");
        assert_eq!(lab.state(id), State::Up);
    }

    #[test]
    fn it_says_how_the_server_calls_itself() {
        let mut lab = Lab::new();
        lab.add(known(&SECRET, &PASSWORD), None);
        let name = "10.9.9.2".to_owned();
        assert!(lab.news.contains(&News::Server { name }));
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
        fn nothing_that_the_server_says_breaks_it(
            noise in proptest::collection::vec(
                (0_u8..5, proptest::collection::vec(any::<u8>(), 0..60)),
                1..30,
            ),
        ) {
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
            for (place, data) in noise {
                // An end is followed by a goodbye, and everything else by one answer or two.
                let sent = lab.hears(id, |gateway| gateway.babbles(place, &data));
                prop_assert!(sent <= 8, "{sent}");
            }
            lab.wait(Duration::from_mins(3));
            prop_assert_eq!(lab.state(id), State::Up);
        }

        #[test]
        fn nothing_that_a_stranger_sends_breaks_it(
            noise in proptest::collection::vec(any::<u8>(), 0..300),
            shared in any::<bool>(),
            like_ike in any::<bool>(),
        ) {
            let mut lab = Lab::new();
            let id = lab.add(known(&SECRET, &PASSWORD), None);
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
