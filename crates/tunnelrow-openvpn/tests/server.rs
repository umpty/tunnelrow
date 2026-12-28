//! The client against a server that says the right things, the wrong ones, and anything at all.

#[cfg(test)]
mod server {
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, State};
    use tunnelrow_core::apart::{About, Apart, Order, Reply};
    use tunnelrow_core::kind::{Answer, News, Purpose, Question};
    use tunnelrow_core::packet;
    use tunnelrow_core::profile::{Hidden, Kind, Offer, SecretText, Secrets};
    use tunnelrow_openvpn::import::read;
    use tunnelrow_openvpn::lab::{Papers, Server, Setup};
    use tunnelrow_openvpn::{Session, Start};

    const PUSH: &str = "PUSH_REPLY,route 10.20.0.0 255.255.0.0,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,ping 10,ping-restart 60";
    const PLACE: &str = "192.0.2.1:1194";

    struct Lab {
        session: Session,
        server: Server,
        now: Instant,
        told: Vec<News>,
        packets: Vec<Vec<u8>>,
    }

    fn shared() -> String {
        let lines = ("0123456789abcdef".repeat(2) + "\n").repeat(16);
        format!("-----BEGIN OpenVPN Static key V1-----\n{lines}-----END OpenVPN Static key V1-----")
    }

    impl Lab {
        fn new(push: &str, more: &str) -> Self {
            let (papers, key) = (Papers::new("server"), shared());
            let ca = &papers.authority;
            let more = more
                .replace("NOT-REVOKED", &papers.lists[0])
                .replace("REVOKED", &papers.lists[1]);
            let file = format!(
                "client\nremote {}\n<ca>\n{ca}\n</ca>\n<tls-crypt>\n{key}\n</tls-crypt>\n{more}",
                PLACE.replace(':', " ")
            );
            let read = read("a".parse().unwrap(), None, file.as_bytes(), &|_| None).unwrap();
            let (Kind::OpenVpn(openvpn), Secrets::Texts(texts)) = (read.profile.kind, read.secrets)
            else {
                panic!("another kind")
            };
            let session = Session::new(Start {
                profile: &openvpn,
                texts: &texts,
                servers: vec![PLACE.parse().unwrap()],
            })
            .unwrap();
            let server = Server::new(&Setup {
                certificate: &papers.certificate,
                key: &papers.key,
                hidden: Some((Hidden::Encrypted, &key)),
                push,
            });
            Self {
                session,
                server,
                now: Instant::now() + Duration::from_secs(1),
                told: Vec::new(),
                packets: Vec::new(),
            }
        }

        /// Carries datagrams to and fro until nobody has anything to say.
        fn settle(&mut self) {
            let from: SocketAddr = PLACE.parse().unwrap();
            let mut actions = Vec::new();
            self.session.tick(self.now, &mut actions);
            for _ in 0..200 {
                let mut next = Vec::new();
                for action in actions {
                    match action {
                        Action::Send { data, .. } => {
                            for back in self.server.take(&data) {
                                self.session.inbound(&back, from, self.now, &mut next);
                            }
                        }
                        Action::Receive(packet) => self.packets.push(packet),
                        Action::Tell(news) => self.told.push(news),
                        _ => {}
                    }
                }
                if next.is_empty() {
                    return;
                }
                actions = next;
            }
        }

        fn pass(&mut self, seconds: u64) {
            self.now += Duration::from_secs(seconds);
            self.settle();
        }

        fn hear(&mut self, datagrams: Vec<Vec<u8>>) {
            let mut actions = Vec::new();
            for data in datagrams {
                self.session
                    .inbound(&data, PLACE.parse().unwrap(), self.now, &mut actions);
            }
            for action in actions {
                match action {
                    Action::Tell(news) => self.told.push(news),
                    Action::Receive(packet) => self.packets.push(packet),
                    _ => {}
                }
            }
        }

        fn state(&self) -> State {
            self.session.health(self.now).state
        }

        fn answer(&mut self, text: &str) {
            let mut actions = Vec::new();
            let text = SecretText::new(text.to_owned());
            self.session
                .answer(Answer::Text { text, keep: false }, self.now, &mut actions);
            self.told
                .extend(actions.into_iter().filter_map(|action| match action {
                    Action::Tell(news) => Some(news),
                    _ => None,
                }));
            // Datagrams of that moment got lost.
            self.pass(2);
        }
    }

    fn offer(told: &[News]) -> Option<&Offer> {
        told.iter().rev().find_map(|news| {
            if let News::Offer(offer) = news {
                Some(offer)
            } else {
                None
            }
        })
    }

    #[test]
    fn connects_and_carries_packets_both_ways() {
        let mut lab = Lab::new(
            PUSH,
            "auth-user-pass\n<auth-user-pass>\neva\nsecret\n</auth-user-pass>",
        );
        lab.settle();
        assert_eq!(lab.state(), State::Up, "{:?}", lab.told);
        assert_eq!(
            offer(&lab.told).unwrap().addresses,
            ["10.8.0.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(lab.server.said[1..3], ["eva", "secret"]);
        let sent = packet::datagram(
            "10.8.0.2:1".parse().unwrap(),
            "10.20.0.1:2".parse().unwrap(),
            b"hello",
        )
        .unwrap();
        let mut actions = Vec::new();
        lab.session
            .outbound(&sent, "10.20.0.1".parse().unwrap(), lab.now, &mut actions);
        let Some(Action::Send { data, .. }) = actions.pop() else {
            panic!("a datagram")
        };
        lab.server.take(&data);
        assert_eq!(lab.server.packets.pop().unwrap(), sent);
        let back = lab.server.send(&sent).unwrap();
        lab.hear(vec![back.clone(), back]);
        assert_eq!(lab.packets, [sent]);
    }

    #[test]
    fn a_server_that_goes_silent_is_lost_and_tried_again() {
        let mut lab = Lab::new(PUSH, "");
        lab.settle();
        assert_eq!(lab.state(), State::Up);
        lab.server.asleep = true;
        lab.pass(31);
        assert_eq!(lab.state(), State::Lost);
        // Nothing was heard for longer than the server allows, so it begins anew.
        lab.pass(40);
        lab.server.asleep = false;
        lab.pass(3);
        lab.pass(3);
        assert_eq!(lab.state(), State::Up);
    }

    #[test]
    fn refusals_are_asked_about_and_never_repeated() {
        let mut lab = Lab::new(
            "AUTH_FAILED",
            "auth-user-pass\n<auth-user-pass>\neva\nwrong\n</auth-user-pass>",
        );
        lab.settle();
        lab.pass(1);
        assert_eq!(lab.state(), State::Asks);
        assert!(matches!(
            lab.told.last(),
            Some(News::Ask(Question::Text { .. }))
        ));
        let before = lab.server.said.len();
        lab.pass(100);
        assert_eq!(lab.server.said.len(), before);

        let mut lab = Lab::new("AUTH_FAILED", "");
        lab.settle();
        assert!(matches!(lab.told.last(), Some(News::Ended { .. })));

        let push = "AUTH_FAILED,CRV1:R,E:number:ZXZh:Code of your phone: now";
        let mut lab = Lab::new(
            push,
            "auth-user-pass\n<auth-user-pass>\neva\nx\n</auth-user-pass>",
        );
        lab.settle();
        let text = "Code of your phone: now".to_owned();
        assert_eq!(lab.told.last(), Some(&News::Ask(Question::Code { text })));
        lab.answer("123");
        assert_eq!(lab.server.said[2], "CRV1::number::123");
    }

    #[test]
    fn a_server_can_ask_for_more_and_end_it() {
        let mut lab = Lab::new(
            "INFO_PRE,WEB_AUTH::https://sso.example.com/",
            "auth-user-pass\n<auth-user-pass>\neva\nx\n</auth-user-pass>",
        );
        lab.settle();
        assert!(matches!(
            lab.told.last(),
            Some(News::Ask(Question::Browser { .. }))
        ));
        let datagrams = lab.server.say(PUSH);
        lab.hear(datagrams);
        assert_eq!(lab.state(), State::Up);
        let datagrams = lab.server.say("HALT,no more");
        lab.hear(datagrams);
        assert_eq!(
            lab.told.last(),
            Some(&News::Ended {
                reason: "the server ended it: no more".to_owned()
            })
        );
    }

    #[test]
    fn what_the_file_does_not_allow_ends_it() {
        for (push, more) in [
            (
                "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,cipher AES-128-GCM",
                "data-ciphers AES-256-GCM",
            ),
            ("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,cipher none", ""),
            (
                "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,compress snappy",
                "",
            ),
            (PUSH, "verify-x509-name other name"),
            (
                PUSH,
                "peer-fingerprint 0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ] {
            let mut lab = Lab::new(push, more);
            lab.settle();
            assert!(
                matches!(lab.told.last(), Some(News::Ended { .. })),
                "{more}: {:?}",
                lab.told
            );
            assert!(offer(&lab.told).is_none());
        }
        Lab::new(
            PUSH,
            "verify-x509-name serv name-prefix\nremote-cert-tls server",
        )
        .settle();
    }

    fn block(name: &str, content: &str) -> String {
        format!("<{name}>\n{content}\n</{name}>\n")
    }

    #[test]
    fn a_revoked_server_is_not_taken() {
        let mut lab = Lab::new(PUSH, &block("crl-verify", "NOT-REVOKED"));
        lab.settle();
        assert_eq!(lab.state(), State::Up, "{:?}", lab.told);
        let mut lab = Lab::new(PUSH, &block("crl-verify", "REVOKED"));
        lab.settle();
        let reason = "the certificate of the server was revoked".to_owned();
        assert_eq!(lab.told.last(), Some(&News::Ended { reason }));
    }

    #[test]
    fn a_locked_key_is_opened_in_each_of_its_forms() {
        let keys = [
            include_str!("locked-aes128.pem"),
            include_str!("locked-aes192.pem"),
            include_str!("locked-aes256.pem"),
            include_str!("locked-des3.pem"),
            include_str!("locked-new.pem"),
        ];
        for key in keys {
            let more = block("cert", include_str!("client.pem")) + &block("key", key);
            let mut lab = Lab::new(PUSH, &more);
            lab.settle();
            assert!(matches!(
                lab.told.last(),
                Some(News::Ask(Question::Text {
                    purpose: Purpose::Passphrase,
                    ..
                }))
            ));
            lab.answer("wrong");
            assert!(
                lab.told.contains(&News::Refused(Purpose::Passphrase)),
                "{:?} {key}",
                lab.told
            );
            assert_eq!(lab.state(), State::Asks);
            assert_eq!(lab.server.said, Vec::<String>::new());
            lab.answer("open");
            assert_eq!(lab.state(), State::Up, "{:?}", lab.told);
        }
    }

    #[test]
    fn options_come_in_parts_and_a_token_takes_the_place_of_the_password() {
        let first = "PUSH_REPLY,route 10.20.0.0 255.255.0.0,auth-token shorter,push-continuation 2";
        let mut lab = Lab::new(
            first,
            "auth-user-pass\n<auth-user-pass>\neva\nsecret\n</auth-user-pass>",
        );
        lab.settle();
        assert_eq!(lab.state(), State::Connecting);
        let datagrams = lab.server.say("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,push-continuation 1");
        lab.hear(datagrams);
        assert_eq!(lab.state(), State::Up);
        assert_eq!(offer(&lab.told).unwrap().networks.len(), 2);
        let datagrams = lab.server.say("RESTART,later");
        lab.hear(datagrams);
        assert_eq!(lab.state(), State::Lost);
        lab.pass(5);
        assert_eq!(lab.server.said[2], "shorter");
        // The token ran out. The password was right before, so it is sent again once.
        let datagrams = lab.server.say("AUTH_FAILED,SESSION:Token expired");
        lab.hear(datagrams);
        lab.pass(5);
        assert_eq!(lab.server.said[2], "secret");
    }

    #[test]
    fn a_server_asks_while_it_waits() {
        let mut lab = Lab::new(
            "INFO_PRE,CR_TEXT:R,E:Which floor?",
            "auth-user-pass\n<auth-user-pass>\neva\nx\n</auth-user-pass>",
        );
        lab.settle();
        let text = "Which floor?".to_owned();
        assert_eq!(lab.told.last(), Some(&News::Ask(Question::Code { text })));
        lab.answer("third");
        lab.pass(3);
        assert!(
            lab.server.said.contains(&"CR_RESPONSE,dGhpcmQ=".to_owned()),
            "{:?}",
            lab.server.said
        );
        let datagrams = lab.server.say("AUTH_PENDING,timeout 120");
        lab.hear(datagrams);
        // Longer than it waits for a server that says nothing about that.
        lab.pass(100);
        assert_eq!(
            lab.told
                .iter()
                .filter(|news| matches!(news, News::Connecting))
                .count(),
            0
        );
    }

    #[test]
    fn it_says_goodbye_and_begins_anew_on_another_network() {
        let mut lab = Lab::new(PUSH, "");
        lab.settle();
        lab.session.renew();
        lab.settle();
        assert_eq!(lab.state(), State::Up);
        let mut actions = Vec::new();
        lab.session.broken(lab.now, &mut actions);
        assert_eq!(lab.state(), State::Lost);
        lab.pass(3);
        assert_eq!(lab.state(), State::Up);
        actions.clear();
        lab.session.close(lab.now, &mut actions);
        assert!(matches!(actions[..], [Action::Send { .. }]));
        assert_eq!(lab.state(), State::Ended);
    }

    #[test]
    fn it_works_in_another_process_as_well() {
        let mut lab = Lab::new(PUSH, "");
        let about = About::of(&lab.session, lab.now);
        assert_eq!(about.state, State::Connecting);
        let mut apart = Apart::new(vec![PLACE.parse().unwrap()], lab.now);
        apart.learn(about, lab.now);
        lab.settle();
        let now = About::of(&lab.session, lab.now);
        assert!(now.is_news(&about) && !now.is_news(&now));
        apart.learn(now, lab.now);
        assert_eq!(
            (apart.health(lab.now).state, apart.overhead(), apart.step()),
            (State::Up, 41, 1)
        );
        assert!(
            apart.allows(PLACE.parse().unwrap()) && !apart.allows("192.0.2.9:53".parse().unwrap())
        );
        // Every order that the service gives does the same as it would here.
        let sent = packet::datagram(
            "10.8.0.2:1".parse().unwrap(),
            "10.20.0.1:2".parse().unwrap(),
            b"hello",
        )
        .unwrap();
        let mut orders = Vec::new();
        apart.outbound(&sent, "10.20.0.1".parse().unwrap(), lab.now, &mut orders);
        let Some(Action::Order(order)) = orders.pop() else {
            panic!("an order")
        };
        let mut actions = Vec::new();
        assert!(order.act(&mut lab.session, lab.now, &mut actions));
        let Some(Reply::Send { data, .. }) = actions.pop().and_then(Reply::from_action) else {
            panic!("a datagram")
        };
        lab.server.take(&data);
        assert_eq!(lab.server.packets.pop().unwrap(), sent);
        let data = lab.server.send(&sent).unwrap();
        apart.inbound(&data, PLACE.parse().unwrap(), lab.now, &mut orders);
        let Some(Action::Order(order)) = orders.pop() else {
            panic!("an order")
        };
        order.act(&mut lab.session, lab.now, &mut actions);
        assert_eq!(
            actions.pop().and_then(Reply::from_action),
            Some(Reply::Receive(sent))
        );
        for order in [
            Order::Renew,
            Order::Broken,
            Order::Answer(Answer::Cancel {}),
        ] {
            assert!(order.act(&mut lab.session, lab.now, &mut actions));
        }
        assert!(!Order::Close.act(&mut lab.session, lab.now, &mut actions));
    }

    #[test]
    fn no_script_or_file_of_a_server_is_known() {
        let mut lab = Lab::new(
            &format!(
                "{PUSH},up /bin/sh,setenv PATH /tmp,ca /etc/passwd,script-security 3,plugin x"
            ),
            "",
        );
        lab.settle();
        assert_eq!(lab.state(), State::Up);
        assert_eq!(offer(&lab.told).unwrap().networks.len(), 2);
    }

    fn texts() -> impl Strategy<Value = String> {
        let word = "(PUSH_REPLY|AUTH_FAILED|INFO_PRE|AUTH_PENDING|RESTART|HALT|CRV1|CR_TEXT|WEB_AUTH|route|route-ipv6|ifconfig|ifconfig-ipv6|cipher|peer-id|tun-mtu|ping|ping-restart|dns|dhcp-option|push-continuation|key-derivation|compress|redirect-gateway|-?[0-9]{1,20}|[0-9a-f:.]{0,20}|255\\.0\\.0\\.0|\\PC{0,8})";
        proptest::collection::vec(word, 0..14)
            .prop_flat_map(|words| {
                let count = words.len();
                (Just(words), proptest::collection::vec("[,: \n]", count))
            })
            .prop_map(|(words, ends)| {
                words
                    .into_iter()
                    .zip(ends)
                    .map(|(word, end)| word + &end)
                    .collect()
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(std::env::var("CASES").ok().and_then(|cases| cases.parse().ok()).unwrap_or(48)))]

        /// After an agreement in order, a server says anything. Nothing breaks, and an offer is only one that can be.
        #[test]
        fn nothing_that_a_server_says_breaks_it(push in texts(), more in proptest::collection::vec(texts(), 0..5), bytes in proptest::collection::vec(any::<u8>(), 0..200), is_wild in any::<bool>()) {
            let mut lab = Lab::new(&push, "auth-user-pass\n<auth-user-pass>\neva\nx\n</auth-user-pass>");
            lab.server.nonsense = is_wild.then(|| bytes.clone());
            lab.settle();
            for text in more {
                let datagrams = lab.server.say(&text);
                lab.hear(datagrams);
            }
            if let Some(data) = lab.server.send(&bytes) {
                lab.hear(vec![data]);
            }
            lab.pass(5);
            for news in &lab.told {
                if let News::Offer(offer) = news {
                    // The service refuses the others.
                    prop_assert!(offer.networks.len() <= 5000);
                }
            }
        }
    }

    #[test]
    fn the_texts_of_a_profile_do_not_show() {
        let texts = BTreeMap::from([(1, SecretText::new("secret".to_owned()))]);
        assert!(!format!("{texts:?}").contains("secret"));
    }
}
