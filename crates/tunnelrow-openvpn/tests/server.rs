//! The client against a server that says the right things, the wrong ones, and anything at all.

#[cfg(test)]
mod server {
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, State};
    use tunnelrow_core::apart::{About, Apart, Order, Reply};
    use tunnelrow_core::kind::{Answer, News, Protocol, Purpose, Question};
    use tunnelrow_core::packet;
    use tunnelrow_core::profile::{Endpoint, Hidden, Kind, Offer, SecretText, Secrets};
    use tunnelrow_openvpn::import::read;
    use tunnelrow_openvpn::lab::{Odd, Papers, Server, Setup};
    use tunnelrow_openvpn::{Session, Start};

    const PUSH: &str = "PUSH_REPLY,route 10.20.0.0 255.255.0.0,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,ping 10,ping-restart 60";
    const PLACE: &str = "192.0.2.1:1194";

    /// A second server for the same VPN.
    const OTHER: &str = "192.0.2.2:1195";

    struct Lab {
        session: Session,
        server: Server,
        /// It is in order when the first one is not.
        other: Server,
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
            Self::odd(push, more, &Odd::default(), false)
        }

        fn odd(push: &str, more: &str, odd: &Odd<'_>, old: bool) -> Self {
            let (papers, key) = (Papers::odd("server", odd), shared());
            let good = Papers::new("server");
            let more = more
                .replace("ABOVE-REVOKED", &papers.above[1])
                .replace("ABOVE", &papers.above[0])
                .replace("NOT-REVOKED", &papers.lists[0])
                .replace("REVOKED", &papers.lists[1])
                .replace("GOOD", &good.authority);
            let file = format!(
                "client\nremote {}\n<ca>\n{}\n</ca>\n<tls-crypt>\n{key}\n</tls-crypt>\n{more}",
                PLACE.replace(':', " "),
                papers.authority
            );
            let read = read("a".parse().unwrap(), None, file.as_bytes(), &|_| None).unwrap();
            let servers = read.profile.kind.servers();
            let (Kind::OpenVpn(openvpn), Secrets::Texts(texts)) = (read.profile.kind, read.secrets)
            else {
                panic!("another kind")
            };
            let at = |endpoint: &Endpoint| endpoint.to_string().parse().unwrap();
            let session = Session::new(Start {
                profile: &openvpn,
                texts: &texts,
                servers: servers
                    .iter()
                    .map(|(endpoint, protocol)| (at(endpoint), *protocol))
                    .collect(),
            })
            .unwrap();
            let server = |papers: &Papers, old| {
                Server::new(&Setup {
                    certificate: &papers.certificate,
                    key: &papers.key,
                    hidden: Some((Hidden::Encrypted, &key)),
                    push,
                    old,
                })
            };
            Self {
                session,
                server: server(&papers, old),
                other: server(&good, false),
                now: Instant::now() + Duration::from_secs(1),
                told: Vec::new(),
                packets: Vec::new(),
            }
        }

        /// Why it does not go on, as the user sees it.
        fn reason(&self) -> &str {
            let mut told = self.told.iter().rev();
            told.find_map(|news| match news {
                News::Lost { reason } => reason.as_deref(),
                News::Ended { reason } => Some(reason),
                _ => None,
            })
            .unwrap_or_default()
        }

        /// Carries datagrams to and fro until nobody has anything to say.
        fn settle(&mut self) {
            let first: SocketAddr = PLACE.parse().unwrap();
            let mut actions = Vec::new();
            self.session.tick(self.now, &mut actions);
            for _ in 0..200 {
                let mut next = Vec::new();
                for action in actions {
                    match action {
                        Action::Send { to, data } => {
                            let server = if to == first {
                                &mut self.server
                            } else {
                                &mut self.other
                            };
                            for back in server.take(&data) {
                                self.session.inbound(&back, to, self.now, &mut next);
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
        assert_eq!(
            lab.told.last(),
            Some(&News::Ask(Question::Code { text, reason: None }))
        );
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
    fn what_the_file_does_not_allow_does_not_connect() {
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
            lab.pass(30);
            assert!(!lab.reason().is_empty(), "{more}: {:?}", lab.told);
            assert_eq!(lab.state(), State::Connecting);
            assert!(offer(&lab.told).is_none());
        }
    }

    fn block(name: &str, content: &str) -> String {
        format!("<{name}>\n{content}\n</{name}>\n")
    }

    /// Connects with odd papers or an old server. Gives whether it is on, and why not.
    fn meets(more: &str, odd: &Odd<'_>, old: bool) -> Option<String> {
        let mut lab = Lab::odd(PUSH, more, odd, old);
        lab.settle();
        if lab.state() == State::Up {
            None
        } else {
            assert!(offer(&lab.told).is_none() && lab.server.said.is_empty());
            Some(lab.reason().to_owned())
        }
    }

    fn refuses(more: &str, odd: &Odd<'_>, reason: &str) {
        let told = meets(more, odd, false).expect("a refusal");
        assert!(told.contains(reason), "{more}: {told}");
    }

    #[test]
    fn a_certificate_has_to_be_one_for_servers_when_the_file_says_so() {
        let fine = Odd::default;
        let no_purpose = Odd {
            no_purpose: true,
            ..fine()
        };
        let no_usage = Odd {
            no_usage: true,
            ..fine()
        };
        let between = Odd {
            between: true,
            ..fine()
        };
        for more in [
            "remote-cert-tls server",
            "remote-cert-eku \"TLS Web Server Authentication\"",
            "ns-cert-type server",
            "setenv opt remote-cert-tls server",
        ] {
            assert_eq!(meets(more, &fine(), false), None);
            // The one in between says nothing about a purpose, as is usual.
            assert_eq!(meets(more, &between, false), None);
            refuses(more, &no_purpose, "not one for servers");
        }
        refuses("remote-cert-tls server", &no_usage, "what its key is for");
        assert_eq!(
            meets("remote-cert-eku 1.3.6.1.5.5.7.3.1", &no_usage, false),
            None
        );
        assert_eq!(meets("", &no_purpose, false), None);
    }

    #[test]
    fn the_name_of_the_server_is_compared_as_the_file_says() {
        let fine = Odd::default;
        let two = Odd {
            second_name: Some("mallory"),
            ..fine()
        };
        let mail = Odd {
            mail: Some("root@example.com"),
            ..fine()
        };
        for (more, odd) in [
            ("verify-x509-name server name", fine()),
            ("verify-x509-name serv name-prefix", fine()),
            ("verify-x509-name CN=server", fine()),
            (
                "verify-x509-name mallory name",
                Odd {
                    second_name: Some("mallory"),
                    ..fine()
                },
            ),
            (
                "verify-x509-name \"CN=server, emailAddress=root@example.com\" subject",
                mail,
            ),
        ] {
            assert_eq!(meets(more, &odd, false), None, "{more}");
        }
        for (more, odd) in [
            ("verify-x509-name serv name", fine()),
            ("verify-x509-name erver name-prefix", fine()),
            ("verify-x509-name Server name-prefix", fine()),
            ("verify-x509-name server subject", fine()),
            ("setenv opt verify-x509-name other name", fine()),
            // The last name counts, or somebody could put one in front.
            ("verify-x509-name server name", two),
        ] {
            refuses(more, &odd, "the server is");
        }
    }

    #[test]
    fn only_the_newest_tls_when_the_file_says_so() {
        for more in ["tls-version-min 1.3", "setenv opt tls-version-min 1.3"] {
            assert_eq!(meets(more, &Odd::default(), false), None);
            assert!(meets(more, &Odd::default(), true).is_some());
        }
        assert_eq!(meets("tls-version-min 1.2", &Odd::default(), true), None);
    }

    #[test]
    fn nobody_on_the_way_to_the_top_may_be_revoked_or_unknown_to_a_list() {
        let fine = Odd::default;
        let between = || Odd {
            between: true,
            ..fine()
        };
        let both = |one: &str, two: &str| block("crl-verify", &format!("{one}\n{two}"));
        assert_eq!(
            meets(&block("crl-verify", "NOT-REVOKED"), &fine(), false),
            None
        );
        assert_eq!(
            meets(&both("NOT-REVOKED", "ABOVE"), &between(), false),
            None
        );
        refuses(&block("crl-verify", "REVOKED"), &fine(), "was revoked");
        refuses(&both("REVOKED", "ABOVE"), &between(), "was revoked");
        refuses(
            &both("NOT-REVOKED", "ABOVE-REVOKED"),
            &between(),
            "was revoked",
        );
        refuses(&block("crl-verify", "NOT-REVOKED"), &between(), "no list");
        let old = Odd {
            old_lists: true,
            ..fine()
        };
        refuses(&block("crl-verify", "NOT-REVOKED"), &old, "too old");
    }

    #[test]
    fn who_vouches_for_the_server_has_to_count_today() {
        refuses(
            "",
            &Odd {
                old_top: true,
                ..Odd::default()
            },
            "has expired",
        );
    }

    #[test]
    fn one_that_others_vouch_for_is_no_top() {
        let papers = Papers::odd(
            "server",
            &Odd {
                between: true,
                ..Odd::default()
            },
        );
        let mark = "-----BEGIN CERTIFICATE-----";
        let (_, between) = papers.certificate.rsplit_once(mark).unwrap();
        let import = |authorities: &str| {
            let text = format!("client\nremote a.example\n<ca>\n{authorities}\n</ca>");
            read("a".parse().unwrap(), None, text.as_bytes(), &|_| None)
        };
        let between = format!("{mark}{between}");
        assert!(import(&format!("{between}\n{}", papers.authority)).is_ok());
        let refused = import(&between).unwrap_err().to_string();
        assert!(refused.contains("stands by itself"), "{refused}");
    }

    #[test]
    fn a_server_that_cannot_be_taken_makes_room_for_the_next() {
        let odd = Odd {
            no_purpose: true,
            ..Odd::default()
        };
        let next = OTHER.replace(':', " ");
        for more in [
            format!("remote-cert-tls server\nremote {next}\n<ca>\nTOP\nGOOD\n</ca>"),
            format!(
                "remote-cert-tls server\n<connection>\nremote {next}\n</connection>\n<ca>\nTOP\nGOOD\n</ca>"
            ),
        ] {
            // Both authorities are in the file.
            let mut lab = Lab::odd(PUSH, &more.replace("TOP\n", ""), &odd, false);
            lab.settle();
            lab.pass(1);
            assert_eq!(lab.state(), State::Up, "{:?}", lab.told);
            assert!(lab.server.said.is_empty() && !lab.other.said.is_empty());
        }
    }

    #[test]
    fn one_forged_message_is_not_the_end() {
        let place: SocketAddr = PLACE.parse().unwrap();
        for forged in [
            &b"\x16\x03\x03\x00\x05hello"[..],
            b"\x15\x03\x03\x00\x02\x02\x28",
            b"\x17\x03\x03\x00\x20broken",
        ] {
            // Nothing hides or signs the messages here.
            let papers = Papers::new("server");
            let file = format!(
                "client\nremote 192.0.2.1 1194\n<ca>\n{}\n</ca>",
                papers.authority
            );
            let read = read("a".parse().unwrap(), None, file.as_bytes(), &|_| None).unwrap();
            let (Kind::OpenVpn(profile), Secrets::Texts(texts)) = (read.profile.kind, read.secrets)
            else {
                panic!("another kind")
            };
            let servers = vec![(place, Protocol::Udp)];
            let mut session = Session::new(Start {
                profile: &profile,
                texts: &texts,
                servers,
            })
            .unwrap();
            let mut server = Server::new(&Setup {
                certificate: &papers.certificate,
                key: &papers.key,
                hidden: None,
                push: PUSH,
                old: false,
            });
            let mut now = Instant::now() + Duration::from_secs(1);
            let (mut actions, mut told) = (Vec::new(), Vec::new());
            session.tick(now, &mut actions);
            let mut round = |session: &mut Session, actions: &mut Vec<Action>, now, forge: bool| {
                for _ in 0..100 {
                    let mut next = Vec::new();
                    for action in std::mem::take(actions) {
                        match action {
                            Action::Send { data, .. } => {
                                for back in server.take(&data) {
                                    if forge && back[0] >> 3 == 8 {
                                        // The answer to the first message, and somebody on the way who is faster after it.
                                        session.inbound(&back, place, now, &mut next);
                                        let message =
                                            [&[4 << 3][..], &back[1..9], &[0, 0, 0, 0, 1], forged]
                                                .concat();
                                        session.inbound(&message, place, now, &mut next);
                                    } else if !forge {
                                        session.inbound(&back, place, now, &mut next);
                                    }
                                }
                            }
                            Action::Tell(news) => told.push(news),
                            _ => {}
                        }
                    }
                    *actions = next;
                }
            };
            round(&mut session, &mut actions, now, true);
            assert_ne!(session.health(now).state, State::Up);
            for _ in 0..30 {
                now += Duration::from_secs(1);
                session.tick(now, &mut actions);
                round(&mut session, &mut actions, now, false);
            }
            assert_eq!(session.health(now).state, State::Up, "{told:?}");
            assert!(!told.iter().any(|news| matches!(news, News::Ended { .. })));
        }
    }

    #[test]
    fn only_its_server_is_heard_and_only_about_this_session() {
        let mut lab = Lab::new(PUSH, "");
        lab.settle();
        let packet = lab.server.send(b"hello, this is a packet").unwrap();
        let mut actions = Vec::new();
        lab.session
            .inbound(&packet, OTHER.parse().unwrap(), lab.now, &mut actions);
        assert_eq!(actions, []);
        lab.session
            .inbound(&packet, PLACE.parse().unwrap(), lab.now, &mut actions);
        assert!(matches!(actions[..], [Action::Receive(_)]));

        // Told that messages of another session arrived, it still sends its own again.
        let mut lab = Lab::new(PUSH, "");
        actions.clear();
        lab.session.tick(lab.now, &mut actions);
        let Some(Action::Send { data, .. }) = actions.pop() else {
            panic!("a first message")
        };
        let back = lab.server.take(&data);
        lab.server.asleep = true;
        lab.hear(back);
        lab.pass(1);
        let confused = lab.server.confuse().unwrap();
        lab.hear(vec![confused]);
        actions.clear();
        lab.session
            .tick(lab.now + Duration::from_secs(9), &mut actions);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::Send { data, .. } if data[0] >> 3 == 4))
        );
    }

    #[test]
    fn new_keys_come_before_the_numbers_of_packets_run_out() {
        let mut lab = Lab::new(PUSH, "");
        lab.settle();
        lab.pass(1);
        assert_eq!(lab.session.agreements(), 1);
        lab.session.wear_out();
        lab.pass(1);
        assert_eq!(lab.session.agreements(), 2);
    }

    #[test]
    fn a_filter_of_the_file_decides_about_what_the_server_says() {
        let push = PUSH.replace(",ifconfig", ",dhcp-option DNS 10.8.0.1,ifconfig");
        let dns = |more: &str| {
            let mut lab = Lab::new(&push, more);
            lab.settle();
            (
                lab.state(),
                offer(&lab.told).map(|offer| offer.dns.len()),
                lab.reason().to_owned(),
            )
        };
        assert_eq!(dns(""), (State::Up, Some(1), String::new()));
        assert_eq!(dns("pull-filter ignore dhcp-option").1, Some(0));
        assert_eq!(
            dns("pull-filter accept dhcp-option\npull-filter ignore dhcp").1,
            Some(1)
        );
        let (state, offer, reason) = dns("pull-filter reject \"dhcp-option DNS\"");
        assert_eq!((state, offer), (State::Connecting, None));
        assert!(reason.contains("which the file refuses"), "{reason}");
    }

    #[test]
    fn no_spelling_gets_around_a_filter() {
        for (spelling, is_read) in [
            (" redirect-gateway def1", true),
            ("  redirect-gateway   def1", true),
            ("\"redirect-gateway\" def1", true),
            ("'redirect-gateway' def1", true),
            ("\"redirect-gateway\"def1", true),
            ("redirect-gateway def1 # x", true),
            ("redirect-gateway \"def1\"", true),
            ("redirect\"-gateway\" def1", false),
            ("redirect\\-gateway def1", false),
            ("\"redirect-gateway def1\"", false),
            ("\"redirect-gateway", false),
            ("Redirect-Gateway def1", false),
            ("--redirect-gateway def1", false),
            ("\u{a0}redirect-gateway def1", false),
            ("#redirect-gateway def1", false),
            (";redirect-gateway def1", false),
        ] {
            let push = PUSH.replace(",ifconfig", &format!(",{spelling},ifconfig"));
            let all = "0.0.0.0/0".parse().unwrap();
            let takes = |more: &str| {
                let mut lab = Lab::new(&push, more);
                lab.settle();
                offer(&lab.told).map(|offer| offer.networks.contains(&all))
            };
            assert_eq!(takes(""), Some(is_read), "{spelling:?}");
            let filter = |verdict| format!("pull-filter {verdict} \"redirect-gateway\"");
            assert_eq!(takes(&filter("ignore")), Some(false), "{spelling:?}");
            if is_read {
                assert_eq!(takes(&filter("reject")), None, "{spelling:?}");
            }
        }
    }

    #[test]
    fn options_with_characters_that_nobody_sees_are_not_taken() {
        for spelling in [
            "\tredirect-gateway def1",
            "route\x0b10.1.0.0",
            "echo \x1b[2J",
            "echo \n x",
        ] {
            let mut lab = Lab::new(
                &PUSH.replace(",ifconfig", &format!(",{spelling},ifconfig")),
                "",
            );
            lab.settle();
            assert!(offer(&lab.told).is_none(), "{spelling:?}");
            assert!(lab.reason().contains("nobody can see"), "{}", lab.reason());
        }
    }

    const SIGNS_IN: &str = "auth-user-pass\n<auth-user-pass>\neva\nsecret\n</auth-user-pass>";

    #[test]
    fn a_refusal_that_is_not_about_the_password_keeps_it() {
        for (said, reason) in [
            (
                "AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)",
                "no shared cipher",
            ),
            ("AUTH_FAILED,TEMP[backoff 30]:busy", "busy"),
            ("AUTH_FAILED,TEMP", "later"),
        ] {
            let mut lab = Lab::new(said, SIGNS_IN);
            lab.settle();
            let is_about_it = |news: &News| matches!(news, News::Refused(_) | News::Ask(_));
            assert!(!lab.told.iter().any(is_about_it), "{:?}", lab.told);
            assert!(lab.reason().contains(reason), "{}", lab.reason());
            if said.contains("backoff") {
                let count = lab.server.said.len();
                lab.pass(25);
                assert_eq!(lab.server.said.len(), count);
            }
            for _ in 0..10 {
                lab.pass(40);
            }
            // It goes on, however often the server says that.
            assert_eq!(lab.state(), State::Connecting);
            assert!(!lab.told.iter().any(is_about_it), "{:?}", lab.told);
        }
    }

    #[test]
    fn a_password_without_an_answer_is_sent_three_times() {
        let mut lab = Lab::new("INFO,nothing", SIGNS_IN);
        lab.settle();
        let mut sent = 0;
        for _ in 0..200 {
            lab.server.said.clear();
            lab.pass(5);
            sent += lab
                .server
                .said
                .iter()
                .filter(|said| *said == "secret")
                .count();
        }
        assert_eq!(sent, 2);
        assert_eq!(
            lab.told.last(),
            Some(&News::Ended {
                reason: "the server gives no answer to the password".to_owned()
            })
        );
    }

    #[test]
    fn it_says_that_nobody_answers() {
        let mut lab = Lab::new(PUSH, "");
        lab.server.asleep = true;
        lab.settle();
        assert_eq!(lab.reason(), "");
        for _ in 0..25 {
            lab.pass(1);
        }
        assert!(lab.reason().contains("does not answer"), "{:?}", lab.told);
        assert_eq!(lab.state(), State::Connecting);
        lab.server.asleep = false;
        lab.pass(5);
        assert_eq!(lab.state(), State::Up);
    }

    #[test]
    fn routes_of_the_server_are_left_when_the_file_has_its_own() {
        let push = PUSH.replace(
            ",ifconfig",
            ",redirect-gateway def1,dhcp-option DNS 10.8.0.1,ifconfig",
        );
        let mut lab = Lab::new(&push, "route-nopull\nroute 10.30.0.0 255.255.0.0");
        lab.settle();
        let offer = offer(&lab.told).unwrap();
        let networks: Vec<String> = offer.networks.iter().map(ToString::to_string).collect();
        assert_eq!(networks, ["10.8.0.0/24", "10.30.0.0/16"]);
        assert_eq!(offer.dns.len(), 0);
    }

    #[test]
    fn a_text_without_an_end_is_not_kept() {
        let mut lab = Lab::new(PUSH, "");
        lab.settle();
        assert_eq!(lab.state(), State::Up);
        for _ in 0..30 {
            let datagrams = lab.server.say(&"x".repeat(5000));
            lab.hear(datagrams);
        }
        assert_eq!(lab.state(), State::Up);
        for _ in 0..30 {
            let datagrams = lab.server.mumble(&"x".repeat(5000));
            lab.hear(datagrams);
        }
        assert_ne!(lab.state(), State::Up);
    }

    #[test]
    fn a_number_that_is_too_large_breaks_nothing() {
        for number in [
            "18446744073709551615",
            "18446744073709551616",
            "9223372036854775807",
        ] {
            let push =
                format!("{PUSH},ping {number},ping-restart {number},keepalive {number} {number}");
            let mut lab = Lab::new(&push, "");
            lab.settle();
            lab.pass(20);
            assert_eq!(lab.state(), State::Up, "{number}");
        }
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
        assert_eq!(
            lab.told.last(),
            Some(&News::Ask(Question::Code { text, reason: None }))
        );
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
        // One over UDP cannot break, so this is about a connection of before.
        lab.session.broken(lab.now, &mut actions);
        assert_eq!(lab.state(), State::Up);
        let mut lab = Lab::new(PUSH, "proto tcp");
        lab.settle();
        assert_eq!(lab.state(), State::Up);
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
