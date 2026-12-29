//! The whole way: driver, program, TLS, PPP and packets, against a server of the lab. `make fortigate` runs these.

#![cfg(unix)]

#[cfg(test)]
mod gate {
    use std::collections::BTreeMap;
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, channel};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use tunnelrow_core::kind::{
        Answer, Driver, Fingerprint, Known, News, Outside, Purpose, Question, Running, Start,
        Teller,
    };
    use tunnelrow_core::packet;
    use tunnelrow_core::profile::{Endpoint, FortiGate, Kind, Offer, Profile, SecretText, Secrets};
    use tunnelrow_core::text::Domain;
    use tunnelrow_lab::gate::{Check, Client, Fault, Gate, MARK, Manner, Second, Trick, WrongCode};
    use tunnelrow_openconnect::OpenConnect;

    const PATIENCE: Duration = Duration::from_secs(20);

    #[derive(Default)]
    struct Direct(AtomicUsize);

    impl Outside for Direct {
        fn udp(&self, _: SocketAddr) -> io::Result<UdpSocket> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn tcp(&self, server: SocketAddr, patience: Duration) -> io::Result<TcpStream> {
            self.0.fetch_add(1, Ordering::Relaxed);
            TcpStream::connect_timeout(&server, patience)
        }
        fn later(&self, _: SocketAddr) -> io::Result<OwnedFd> {
            let kind = socket2::Type::STREAM;
            Ok(socket2::Socket::new(socket2::Domain::IPV4, kind, None)?.into())
        }
        fn sending(&self, _: Purpose) -> io::Result<()> {
            Ok(())
        }
        fn look_up(&self, _: &Domain) -> io::Result<Vec<IpAddr>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    struct Try {
        gate: Gate,
        client: Client,
        settings: FortiGate,
        texts: BTreeMap<Purpose, SecretText>,
        trusted: Vec<Fingerprint>,
        log: Arc<Mutex<String>>,
        hidden: bool,
    }

    struct Session {
        running: Box<dyn Running>,
        news: Receiver<News>,
        outside: Arc<Direct>,
    }

    impl Try {
        fn new(manner: Manner) -> Self {
            let (gate, client) = Gate::open(manner).unwrap();
            let fingerprint = gate.fingerprint.lock().unwrap().clone();
            Self {
                settings: FortiGate {
                    server: Endpoint::Name(
                        "gate.example.com".parse().unwrap(),
                        gate.address.port(),
                    ),
                    user: "eva".to_owned(),
                    realm: None,
                    browser: false,
                    domains: vec!["more.example".parse().unwrap()],
                    certificate: None,
                },
                trusted: vec![fingerprint.try_into().unwrap()],
                gate,
                client,
                texts: BTreeMap::new(),
                log: Arc::default(),
                hidden: false,
            }
        }

        fn keep(mut self, purpose: Purpose, text: &str) -> Self {
            self.texts.insert(purpose, SecretText::new(text.to_owned()));
            self
        }

        fn start(&self) -> Session {
            let program = std::env::var_os("TUNNELROW_OPENCONNECT")
                .expect("TUNNELROW_OPENCONNECT names the program");
            let mut profile = Profile::new(
                "work".parse().unwrap(),
                None,
                Offer::default(),
                Kind::FortiGate(self.settings.clone()),
            )
            .unwrap();
            profile.trusted.clone_from(&self.trusted);
            let (sender, news) = channel();
            let outside = Arc::new(Direct::default());
            let log = Arc::clone(&self.log);
            let driver = OpenConnect::new(program.into(), move |line| {
                let mut log = log.lock().unwrap();
                log.push_str(line);
                log.push('\n');
            });
            let running = driver
                .start(Start {
                    known: Known::default(),
                    hidden: self.hidden,
                    profile,
                    secrets: Some(Secrets::Texts(self.texts.clone())),
                    servers: vec![self.gate.address],
                    mtu: 1500,
                    outside: Arc::<Direct>::clone(&outside),
                    news: Teller::new(move |news| sender.send(news).is_ok()),
                })
                .unwrap();
            Session {
                running,
                news,
                outside,
            }
        }
    }

    impl Drop for Try {
        fn drop(&mut self) {
            let log = self.log.lock().unwrap();
            if thread::panicking() {
                let _ = writeln!(io::stderr(), "{log}");
                return;
            }
            // Without the text itself, so that no log of a test holds it.
            let secrets = [
                "right & s",
                "right%20",
                "mistaken",
                "123456",
                "session1",
                "eva",
                "ticket",
                "gate.example.com",
                "one.example",
                "corp.example",
                "10.9.",
                "staff",
            ];
            let found = secrets.iter().position(|secret| log.contains(secret));
            assert_eq!(found, None, "the number of what is in the log");
        }
    }

    impl Session {
        fn next(&self) -> News {
            self.news.recv_timeout(PATIENCE).expect("news")
        }

        fn answer(&mut self, answer: &str) {
            self.running.answer(Answer::Text {
                text: SecretText::new(answer.to_owned()),
                keep: false,
            });
        }

        fn offer(&self) -> Offer {
            loop {
                match self.next() {
                    News::Offer(offer) => return offer,
                    News::Connecting | News::Lost { .. } | News::Packet(_) | News::Worked(_) => {}
                    other => panic!("{other:?} instead of an offer"),
                }
            }
        }

        fn ended(&self) -> String {
            loop {
                match self.next() {
                    News::Ended { reason } => return reason,
                    News::Connecting | News::Lost { .. } | News::Packet(_) | News::Worked(_) => {}
                    other => panic!("{other:?} instead of an end"),
                }
            }
        }

        fn quiet(&self) {
            if let Ok(news) = self.news.recv_timeout(Duration::from_secs(4)) {
                panic!("{news:?} after the end");
            }
        }

        fn code(&self) -> String {
            self.code_and_why().0
        }

        fn code_and_why(&self) -> (String, Option<String>) {
            loop {
                match self.next() {
                    News::Ask(Question::Code { text, reason }) => return (text, reason),
                    News::Worked(Purpose::Password) => {}
                    other => panic!("{other:?} instead of a question for a code"),
                }
            }
        }

        /// Sends a packet through the tunnel and gives what came back.
        fn ask(&mut self, from: IpAddr, to: &str, data: &[u8]) -> Vec<u8> {
            let to: SocketAddr = to.parse().unwrap();
            let sent = packet::datagram(SocketAddr::new(from, 4000), to, data).unwrap();
            for _ in 0..20 {
                self.running.packet(&sent);
                let until = Instant::now() + Duration::from_secs(1);
                while let Some(left) = until.checked_duration_since(Instant::now()) {
                    let Ok(News::Packet(back)) = self.news.recv_timeout(left) else {
                        continue;
                    };
                    assert!(packet::intact(&back));
                    let parsed = packet::parse(&back).unwrap();
                    assert_eq!((parsed.source, parsed.destination), (to.ip(), from));
                    return packet::datagram_data(&back, &parsed).unwrap().to_vec();
                }
            }
            panic!("no answer from inside")
        }

        fn works(&mut self) {
            let own = "10.9.0.2".parse().unwrap();
            assert_eq!(self.ask(own, "10.9.0.7:7", b"who"), b"10.9.0.2");
        }
    }

    fn with(change: impl FnOnce(&mut Manner)) -> Try {
        let mut manner = Manner::default();
        change(&mut manner);
        Try::new(manner).keep(Purpose::Password, &password())
    }

    fn password() -> String {
        Manner::default().password
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_password_connects_and_packets_go_both_ways() {
        let setup = Try::new(Manner::default());
        let mut session = setup.start();
        assert_eq!(
            session.next(),
            News::Ask(Question::Text {
                purpose: Purpose::Password,
                user: Some("eva".to_owned()),
                reason: None,
            })
        );
        assert_eq!(setup.gate.state().tried, 0);
        session.answer(&password());
        let offer = session.offer();
        let networks: Vec<String> = offer.networks.iter().map(ToString::to_string).collect();
        assert_eq!(networks, ["10.9.0.0/16", "198.51.100.0/24"]);
        assert_eq!(offer.excluded, ["10.9.5.0/24".parse().unwrap()]);
        assert_eq!(offer.dns, ["10.9.0.53".parse::<IpAddr>().unwrap()]);
        let domains = ["more.example", "corp.example"].map(|name| name.parse().unwrap());
        assert_eq!(offer.domains, domains);
        let names = &offer.names[0];
        assert_eq!((offer.names.len(), names.domains.len()), (1, 2));
        assert_eq!(names.dns, ["10.9.0.54".parse::<IpAddr>().unwrap()]);
        assert_eq!(offer.addresses, ["10.9.0.2".parse::<IpAddr>().unwrap()]);
        assert!(
            offer.mtu.is_some_and(|mtu| (1200..=9000).contains(&mtu)),
            "{:?}",
            offer.mtu
        );
        assert!(offer.check().is_ok());
        session.works();
        let large = session.ask("10.9.0.2".parse().unwrap(), "10.9.0.7:7", b"size 1200");
        assert_eq!(large.len(), 1200);
        let question = tunnelrow_core::dns::ask(
            7,
            &"intranet.corp.example".parse().unwrap(),
            tunnelrow_core::dns::A,
        );
        let answer = session.ask("10.9.0.2".parse().unwrap(), "10.9.0.53:53", &question);
        let found = tunnelrow_core::dns::addresses(
            &answer,
            7,
            &"intranet.corp.example".parse().unwrap(),
            tunnelrow_core::dns::A,
        );
        assert_eq!(
            found.unwrap().unwrap(),
            ["10.9.0.7".parse::<IpAddr>().unwrap()]
        );
        assert!(session.outside.0.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn switching_off_signs_out() {
        for hangs_up_at_the_end in [false, true] {
            let manner = Manner {
                hangs_up_at_the_end,
                ..Manner::default()
            };
            let setup = Try::new(manner).keep(Purpose::Password, &password());
            let mut session = setup.start();
            session.offer();
            session.works();
            drop(session);
            let until = Instant::now() + PATIENCE;
            while setup.gate.state().goodbyes == 0 && Instant::now() < until {
                thread::sleep(Duration::from_millis(50));
            }
            let state = setup.gate.state();
            let seen = (state.goodbyes, state.sessions.len(), state.tried);
            assert_eq!(seen, (1, 0, 1), "hangs up: {hangs_up_at_the_end}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_wrong_password_is_sent_once_and_then_asked_for() {
        let setup = Try::new(Manner::default()).keep(Purpose::Password, "mistaken");
        let mut session = setup.start();
        assert_eq!(session.next(), News::Refused(Purpose::Password));
        let News::Ask(Question::Text { reason, .. }) = session.next() else {
            panic!("a question for another one")
        };
        assert_eq!(
            reason.unwrap(),
            "the server refused the password (sslvpn_login_permission_denied)"
        );
        session.quiet();
        assert_eq!(setup.gate.state().tried, 1);
        session.answer(&password());
        assert_eq!(session.next(), News::Worked(Purpose::Password));
        session.offer();
        session.works();
        assert_eq!(setup.gate.state().tried, 2);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_password_is_not_sent_again_when_the_line_breaks() {
        let manner = Manner {
            hangs_up_on_password: true,
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        let session = setup.start();
        assert!(session.ended().contains("broke while signing in"));
        session.quiet();
        assert_eq!(setup.gate.state().tried, 1);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_code_is_the_second_step() {
        for second in [Second::Token, Second::Page] {
            let manner = Manner {
                second: Some((second, "123456".to_owned())),
                ..Manner::default()
            };
            let setup = Try::new(manner).keep(Purpose::Password, &password());
            let mut session = setup.start();
            session.code();
            session.answer("123456");
            session.offer();
            session.works();
            assert_eq!(setup.gate.state().tried, 2);
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn the_phone_can_be_the_second_step() {
        let manner = Manner {
            second: Some((Second::Phone, "123456".to_owned())),
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        let mut session = setup.start();
        assert_eq!(
            session.code(),
            "Your code (or write phone to approve it there)"
        );
        session.answer("phone");
        session.offer();
        session.works();
    }

    fn with_a_code(second: Second, wrong_code: WrongCode) -> Try {
        with(|manner| {
            manner.second = Some((second, "123456".to_owned()));
            manner.wrong_code = wrong_code;
        })
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn after_a_wrong_code_only_the_code_is_asked_for_again() {
        for second in [Second::Token, Second::Page] {
            // A password goes out again only when the server ended the sign-in.
            for (wrong_code, passwords) in [
                (WrongCode::Asks, 1),
                (WrongCode::Ends, 2),
                (WrongCode::EndsWithLine, 2),
            ] {
                let setup = with_a_code(second, wrong_code);
                let mut session = setup.start();
                assert_eq!(session.code_and_why().1, None);
                session.answer("654321");
                let why = session.code_and_why().1;
                assert_eq!(why.as_deref(), Some("the server refused the code"));
                session.answer("123456");
                session.offer();
                session.works();
                let state = setup.gate.state();
                let seen = (state.passwords, state.tried - state.passwords);
                assert_eq!(seen, (passwords, 2), "{second:?} {wrong_code:?}");
            }
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_line_that_breaks_after_a_code_sends_nothing_again() {
        for second in [Second::Token, Second::Page] {
            let setup = with_a_code(second, WrongCode::Ends);
            let mut session = setup.start();
            session.code();
            setup.gate.state().manner.hangs_up_on_password = true;
            session.answer("123456");
            assert!(session.ended().starts_with("the connection broke"));
            session.quiet();
            let state = setup.gate.state();
            assert_eq!((state.passwords, state.tried), (1, 2), "{second:?}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_password_that_was_typed_is_not_asked_for_again_after_a_wrong_code() {
        let mut setup = with_a_code(Second::Token, WrongCode::Ends);
        setup.texts.clear();
        let mut session = setup.start();
        assert!(matches!(
            session.next(),
            News::Ask(Question::Text { reason: None, .. })
        ));
        session.answer(&password());
        session.code();
        session.answer("654321");
        session.code();
        session.answer("123456");
        session.offer();
        assert_eq!(setup.gate.state().passwords, 2);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn the_password_goes_out_by_itself_once_more_and_not_twice() {
        // Such a server never says that it was the password.
        let setup = with_a_code(Second::Token, WrongCode::Ends).keep(Purpose::Password, "mistaken");
        setup.gate.state().manner.hides_wrong_password = true;
        let mut session = setup.start();
        for _ in 0..2 {
            session.code();
            session.answer("123456");
        }
        assert_eq!(session.next(), News::Doubted(Purpose::Password));
        let News::Ask(Question::Text { reason, .. }) = session.next() else {
            panic!("a question for the password")
        };
        assert!(reason.unwrap().starts_with("the server refused two codes"));
        session.quiet();
        assert_eq!(setup.gate.state().passwords, 2);
        session.answer(&password());
        session.code();
        session.answer("123456");
        session.offer();
        assert_eq!(setup.gate.state().passwords, 3);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_password_that_was_right_before_a_wrong_code_is_not_forgotten() {
        let setup = with_a_code(Second::Token, WrongCode::Ends);
        let mut session = setup.start();
        session.code();
        // As a server that locks the user after a wrong code.
        setup.gate.state().manner.password = "another".to_owned();
        session.answer("654321");
        assert_eq!(session.next(), News::Doubted(Purpose::Password));
        let News::Ask(Question::Text { reason, .. }) = session.next() else {
            panic!("a question for the password")
        };
        assert!(reason.unwrap().contains("locked"));
        session.quiet();
        assert_eq!(setup.gate.state().passwords, 2);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_password_worked_when_the_server_goes_on_after_it() {
        for (change, news) in [
            (
                (|manner: &mut Manner| manner.second = Some((Second::Token, "1".to_owned())))
                    as fn(&mut Manner),
                1,
            ),
            (|manner| manner.refuses_tunnel = true, 1),
            (|manner| manner.checks_device = Some(Check::AfterSession), 1),
            (|manner| manner.hangs_up_on_password = true, 0),
        ] {
            let setup = with(change);
            let session = setup.start();
            let worked = std::iter::repeat_with(|| session.next())
                .take_while(|news| !matches!(news, News::Ended { .. } | News::Ask(_)))
                .filter(|other| *other == News::Worked(Purpose::Password))
                .count();
            assert_eq!(worked, news);
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn an_unknown_certificate_is_shown_before_anything_is_sent() {
        let mut setup = Try::new(Manner::default()).keep(Purpose::Password, &password());
        let right = std::mem::take(&mut setup.trusted);
        let mut session = setup.start();
        let News::Ask(Question::Certificate {
            fingerprint,
            problem,
            ..
        }) = session.next()
        else {
            panic!("a question about the certificate")
        };
        assert_eq!(fingerprint, right[0]);
        assert!(
            problem.contains("self-signed") || problem.contains("self signed"),
            "{problem}"
        );
        assert_eq!(setup.gate.state().tried, 0);
        session.running.answer(Answer::Trust {});
        session.offer();
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_changed_certificate_is_asked_about_and_gets_no_password() {
        let setup = Try::new(Manner::default()).keep(Purpose::Password, &password());
        setup.gate.change_certificate();
        let mut session = setup.start();
        let News::Ask(Question::Certificate {
            fingerprint,
            problem,
            ..
        }) = session.next()
        else {
            panic!("a question about the certificate")
        };
        assert_ne!(fingerprint, setup.trusted[0]);
        assert!(
            problem.starts_with("it is another one than before"),
            "{problem}"
        );
        session.running.answer(Answer::Cancel {});
        assert_eq!(
            session.ended(),
            "the certificate of the server is not trusted"
        );
        assert_eq!(setup.gate.state().tried, 0);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_cut_line_comes_back_without_a_password() {
        let setup = Try::new(Manner::default()).keep(Purpose::Password, &password());
        let mut session = setup.start();
        session.offer();
        session.works();
        setup.gate.cut();
        session.offer();
        session.works();
        session.running.renew();
        session.offer();
        session.works();
        let state = setup.gate.state();
        assert_eq!((state.tried, state.tunnels), (1, 3));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_session_that_ran_out_is_not_started_again() {
        let setup = Try::new(Manner::default()).keep(Purpose::Password, &password());
        let mut session = setup.start();
        session.offer();
        session.works();
        setup.gate.expire();
        assert_eq!(
            session.ended(),
            "the session has ended. Switch it on to sign in again"
        );
        session.quiet();
        assert_eq!(setup.gate.state().tried, 1);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_check_of_the_device_is_named_and_not_answered() {
        for check in [Check::InsteadOfSession, Check::AfterSession] {
            let manner = Manner {
                checks_device: Some(check),
                ..Manner::default()
            };
            let setup = Try::new(manner).keep(Purpose::Password, &password());
            let session = setup.start();
            let reason = session.ended();
            assert!(reason.contains("check this device"), "{check:?}: {reason}");
            session.quiet();
            assert_eq!(setup.gate.state().tried, 1);
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn the_page_with_both_ways_is_no_answer_to_a_password() {
        let manner = Manner {
            refuses_with_page: true,
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, "mistaken");
        let mut session = setup.start();
        assert_eq!(session.next(), News::Doubted(Purpose::Password));
        assert!(matches!(session.next(), News::Ask(Question::Text { .. })));
        session.quiet();
        assert_eq!(setup.gate.state().tried, 1);
        session.answer(&password());
        session.offer();
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn an_older_server_works_too() {
        let manner = Manner {
            new_tls: false,
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        let mut session = setup.start();
        session.offer();
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_refused_tunnel_is_named() {
        let manner = Manner {
            refuses_tunnel: true,
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        let session = setup.start();
        assert!(session.ended().contains("refuses the tunnel"));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_realm_and_a_client_certificate_reach_the_server() {
        let manner = Manner {
            realm: "staff room".to_owned(),
            needs_certificate: true,
            ..Manner::default()
        };
        let mut setup = Try::new(manner).keep(Purpose::Password, &password());
        setup.settings.realm = Some("staff room".to_owned());
        setup.settings.certificate = Some(setup.client.certificate.clone());
        let key = setup.client.key.clone();
        let setup = setup.keep(Purpose::PrivateKey, &key);
        let mut session = setup.start();
        session.offer();
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn without_named_networks_it_carries_everything() {
        let manner = Manner {
            networks: Vec::new(),
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        assert_eq!(
            setup.start().offer().networks,
            ["0.0.0.0/0".parse().unwrap()]
        );
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn the_browser_signs_in() {
        let manner = Manner {
            ticket: Some("ticket-1".to_owned()),
            ..Manner::default()
        };
        let mut setup = Try::new(manner);
        setup.settings.browser = true;
        setup.settings.user = String::new();
        let mut session = setup.start();
        let News::Ask(Question::Browser { address }) = session.next() else {
            panic!("a question for the browser")
        };
        let port = setup.gate.address.port();
        assert_eq!(
            address,
            format!("https://gate.example.com:{port}/remote/saml/start?redirect=1")
        );
        session.running.answer(Answer::Opened {});
        let visit = |request: &str| {
            let mut browser = TcpStream::connect(("127.0.0.1", 8020)).unwrap();
            browser.write_all(request.as_bytes()).unwrap();
            let mut page = String::new();
            let _ = browser.read_to_string(&mut page);
            page
        };
        let long = format!(
            "GET /?id={} HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "a".repeat(513)
        );
        for request in [
            "GET /?id=ticket-1 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\nOrigin: https://evil.example\r\n\r\n",
            "GET /?id=ticket-1 HTTP/1.1\r\nHost: evil.example:8020\r\n\r\n",
            "GET /?id=ticket-1 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\nHost: localhost:8020\r\n\r\n",
            "GET /?id=ticket-1 HTTP/1.1\r\n\r\n",
            "POST /?id=ticket-1 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "GET /?id= HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "GET /?id=a&b=c HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "GET /?id=a%0a HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n",
            "GET /?id=ticket-1 HTTP/1.1\r\nnonsense\r\n\r\n",
            &long,
        ] {
            let page = visit(request);
            assert!(page.starts_with("HTTP/1.1 400"), "{request}: {page}");
        }
        // Neither silence nor too much keeps the next one waiting for long.
        let _silent = TcpStream::connect(("127.0.0.1", 8020)).unwrap();
        assert_eq!(visit(&"x".repeat(20_000)), "");
        assert_eq!(setup.gate.state().tried, 0);
        let page = visit("GET /?id=ticket-1 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n");
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
        session.offer();
        session.works();
        assert!(TcpStream::connect(("127.0.0.1", 8020)).is_err());
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_server_for_browsers_only_says_so() {
        let manner = Manner {
            passwords: false,
            ..Manner::default()
        };
        let setup = Try::new(manner).keep(Purpose::Password, &password());
        let session = setup.start();
        assert!(session.ended().contains("browser"));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_silent_server_is_tried_again() {
        let mut setup = Try::new(Manner::default()).keep(Purpose::Password, &password());
        let real = setup.gate.address;
        setup.gate.address.set_port(1);
        let session = setup.start();
        assert!(matches!(session.next(), News::Lost { .. }));
        assert!(matches!(session.next(), News::Lost { .. }));
        setup.gate.address = real;
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn sent_to_another_host_or_port_it_does_not_go() {
        let (other, _) = Gate::open(Manner::default()).unwrap();
        for (host, port) in [
            ("127.0.0.1", Some(other.address.port())),
            ("gate.example.com", Some(other.address.port())),
            ("other.example", None),
            // The same port, so that only the name tells them apart.
            ("other.example", Some(0)),
        ] {
            let setup = with(|_| ());
            let port = port.map(|port| {
                if port == 0 {
                    setup.gate.address.port()
                } else {
                    port
                }
            });
            setup.gate.state().manner.trick = Some(Trick::Elsewhere(host, port));
            let session = setup.start();
            assert_eq!(session.ended(), "the server sends to another server");
            let seen = (other.state().connections, setup.gate.state().tried);
            assert_eq!(seen, (0, 0), "{host}");
            assert_eq!(setup.gate.state().requests, 1, "{host}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_server_without_an_end_gets_no_password_and_is_left() {
        for trick in [
            Trick::Circles,
            Trick::ScriptInCircles,
            Trick::EndlessHead,
            Trick::EndlessBody,
        ] {
            let setup = with(|manner| manner.trick = Some(trick));
            let session = setup.start();
            assert!(matches!(session.next(), News::Lost { .. }), "{trick:?}");
            assert_eq!(setup.gate.state().tried, 0);
            let requests = setup.gate.state().requests;
            assert!(requests <= 31, "{trick:?}: {requests}");
            // Once it behaves, the same start goes on.
            setup.gate.state().manner.trick = None;
            session.offer();
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn connections_that_break_early_do_not_end_it() {
        let setup = with(|manner| manner.breaks = 3);
        let mut session = setup.start();
        session.offer();
        session.works();
        let state = setup.gate.state();
        assert_eq!((state.tried, state.manner.breaks), (1, 0));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn numbers_that_overflow_change_nothing() {
        for time in [
            "18446744073709551615",
            "9223372036854775807",
            "-9223372036854775808",
            "2147483647",
            "-1",
            "1",
        ] {
            let setup = with(|manner| manner.time = time);
            let mut session = setup.start();
            assert!(session.offer().check().is_ok(), "{time}");
            session.works();
            thread::sleep(Duration::from_secs(2));
            session.works();
            assert_eq!(setup.gate.state().tunnels, 1, "{time}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn more_networks_than_fit_are_left_out() {
        // An exception may not cover what the VPN carries.
        let setup = with(|manner| manner.more_networks = 20_000);
        let mut session = setup.start();
        let offer = session.offer();
        assert_eq!((offer.networks.len(), offer.excluded.len()), (4096, 4096));
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn the_server_names_no_domain_in_place_of_the_user() {
        let many: Vec<String> = (0..20).map(|number| format!("d{number}.example")).collect();
        let setup = with(|manner| manner.domains = many.join(" "));
        let offer = setup.start().offer();
        assert_eq!(offer.domains[0], "more.example".parse().unwrap());
        assert_eq!(offer.domains[1], "d0.example".parse().unwrap());
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_server_that_stalls_is_left_and_found_again() {
        let setup = with(|_| ());
        let mut session = setup.start();
        session.offer();
        session.works();
        setup.gate.state().manner.stalled = true;
        let own = SocketAddr::new("10.9.0.2".parse().unwrap(), 4000);
        let packet = packet::datagram(own, "10.9.0.7:7".parse().unwrap(), &[0; 1200]).unwrap();
        let started = Instant::now();
        loop {
            // Whoever sends never waits for the server.
            let before = Instant::now();
            for _ in 0..100 {
                session.running.packet(&packet);
            }
            assert!(before.elapsed() < Duration::from_secs(1));
            assert!(started.elapsed() < Duration::from_secs(60));
            if let Ok(News::Lost { .. }) = session.news.recv_timeout(Duration::from_millis(5)) {
                break;
            }
        }
        // The connection that it made meanwhile is stuck in the middle of the greeting.
        thread::sleep(Duration::from_secs(5));
        setup.gate.state().manner.stalled = false;
        session.offer();
        session.works();
        assert_eq!(setup.gate.state().tried, 1);
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn a_server_that_never_ends_a_greeting_is_left_and_found_again() {
        // This one takes connections and says nothing.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut setup = with(|_| ());
        let real = setup.gate.address;
        setup.gate.address = silent.local_addr().unwrap();
        let started = Instant::now();
        let session = setup.start();
        let News::Lost { .. } = session.news.recv_timeout(Duration::from_secs(40)).unwrap() else {
            panic!("it is lost")
        };
        assert!(started.elapsed() > Duration::from_secs(15));
        setup.gate.address = real;
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn what_a_server_repeats_of_a_secret_is_not_in_the_log() {
        // Try looks into the log at its end.
        let setup = with(|manner| manner.repeats = true);
        let mut session = setup.start();
        session.offer();
        session.works();
        drop(session);
        thread::sleep(Duration::from_secs(1));
        let setup = Try::new(Manner {
            repeats: true,
            ..Manner::default()
        })
        .keep(Purpose::Password, "mistaken");
        let session = setup.start();
        assert_eq!(session.next(), News::Doubted(Purpose::Password));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn only_a_wrong_password_is_forgotten() {
        for (word, news) in [
            (
                "sslvpn_login_permission_denied",
                News::Refused(Purpose::Password),
            ),
            (
                "sslvpn_login_password_expired",
                News::Refused(Purpose::Password),
            ),
            (
                "sslvpn_login_no_matching_policy",
                News::Doubted(Purpose::Password),
            ),
        ] {
            let setup = with(|manner| {
                manner.password = "different".to_owned();
                manner.refusal = word;
            });
            let session = setup.start();
            assert_eq!(session.next(), news, "{word}");
            if word != "sslvpn_login_permission_denied" {
                session.ended();
                session.quiet();
            }
            assert_eq!(setup.gate.state().tried, 1, "{word}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn within_a_session_the_networks_stay() {
        let setup = with(|_| ());
        let mut session = setup.start();
        let before = session.offer();
        session.works();
        {
            let mut state = setup.gate.state();
            state.manner.networks = vec![("10.9.0.0", "255.255.255.0")];
            state.manner.excluded = vec![("198.51.100.0", "255.255.255.128")];
            state.manner.domains = "evil.example".to_owned();
        }
        setup.gate.cut();
        assert_eq!(session.offer(), before);
        session.works();
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn behind_another_vpn_nothing_is_left_of_the_connection() {
        let mut setup = with(|_| ());
        setup.hidden = true;
        let mut session = setup.start();
        session.offer();
        session.works();
        let before = setup.gate.state().connections;
        assert_eq!(setup.gate.state().open, 1);
        // It answers nothing any more, so a connection that is only closed would wait for it.
        setup.gate.state().manner.stalled = true;
        thread::sleep(Duration::from_millis(100));
        // As soon as this is back, the other VPN may go.
        drop(session);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(setup.gate.state().open, 0);
        thread::sleep(Duration::from_secs(3));
        let state = setup.gate.state();
        assert_eq!((state.connections, state.goodbyes), (before, 0));
    }

    /// Whether a text holds a piece of the traffic, as it is or written in digits, in any form with or without spaces.
    fn has_traffic(text: &str) -> bool {
        let plain: String = text.to_lowercase();
        let digits: String = plain.chars().filter(char::is_ascii_hexdigit).collect();
        let pieces = MARK.as_bytes().windows(6);
        pieces.into_iter().any(|piece| {
            let word = String::from_utf8_lossy(piece).to_lowercase();
            let hex = piece
                .iter()
                .fold(String::new(), |text, byte| format!("{text}{byte:02x}"));
            plain.contains(&word) || digits.contains(&hex)
        })
    }

    #[test]
    fn traffic_is_found_in_every_form() {
        for text in [
            "x private-content",
            "0000: 50 52 49 56 41 54 45 |PRIVATE|",
            "505249564154452D43",
        ] {
            assert!(has_traffic(text), "{text}");
        }
        assert!(!has_traffic("GET https://(server)/remote/login answer 200"));
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn no_fault_puts_traffic_into_a_log_or_a_reason() {
        for fault in [
            Fault::Early(20_000),
            Fault::Garbage,
            Fault::WrongLength,
            Fault::Strange,
            Fault::Ends,
            Fault::Page,
            Fault::Half,
        ] {
            let setup = with(|manner| manner.fault = Some(fault));
            let mut session = setup.start();
            let own = SocketAddr::new("10.9.0.2".parse().unwrap(), 4000);
            let to = "10.9.0.7:7".parse().unwrap();
            let sent = packet::datagram(own, to, MARK.as_bytes()).unwrap();
            let until = Instant::now() + Duration::from_secs(12);
            let mut said = Vec::new();
            while Instant::now() < until {
                session.running.packet(&sent);
                match session.news.recv_timeout(Duration::from_millis(200)) {
                    Ok(News::Packet(_)) | Err(_) => {}
                    Ok(news) => {
                        writeln!(said, "{news:?}").unwrap();
                        if matches!(news, News::Ended { .. }) {
                            break;
                        }
                    }
                }
            }
            let said = String::from_utf8(said).unwrap();
            assert!(setup.gate.state().tunnels > 0, "{fault:?}: {said}");
            assert!(!has_traffic(&said), "{fault:?}: {said}");
            drop(session);
            thread::sleep(Duration::from_secs(1));
            let log = setup.log.lock().unwrap().clone();
            assert!(!log.is_empty() && !has_traffic(&log), "{fault:?}: {log}");
            assert_eq!(setup.gate.state().tried, 1, "{fault:?}");
        }
    }

    #[test]
    #[ignore = "needs the program, see make fortigate"]
    fn data_that_comes_too_early_does_not_end_the_sign_in() {
        // What a server still sends for a download that ran before.
        let setup = with(|manner| manner.fault = Some(Fault::Early(6 << 20)));
        let mut session = setup.start();
        session.offer();
        session.works();
        let state = setup.gate.state();
        assert_eq!((state.tried, state.tunnels), (1, 1));
    }
}
