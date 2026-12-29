//! A program that somebody took over: small scripts take its place, and say what they have no reason to say.

#![cfg(unix)]

#[cfg(test)]
mod program {
    use std::collections::BTreeMap;
    use std::io;
    use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc::{Receiver, channel};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tunnelrow_core::kind::{
        Driver, Known, News, Outside, Purpose, Question, Running, Start, Teller,
    };
    use tunnelrow_core::profile::{FortiGate, Kind, Offer, Profile, SecretText, Secrets};
    use tunnelrow_core::text::Domain;
    use tunnelrow_openconnect::OpenConnect;

    const SECRET: &str = "kept";

    /// Writes down what happens, in its order. It only has a server when that is said.
    struct Watch {
        seen: Arc<Mutex<Vec<String>>>,
        can_write: bool,
    }

    impl Watch {
        fn note(&self, what: &str) {
            self.seen.lock().unwrap().push(what.to_owned());
        }
    }

    impl Outside for Watch {
        fn udp(&self, _: SocketAddr) -> io::Result<UdpSocket> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn tcp(&self, _: SocketAddr, _: Duration) -> io::Result<TcpStream> {
            self.note("connect");
            Err(io::ErrorKind::ConnectionRefused.into())
        }
        fn later(&self, _: SocketAddr) -> io::Result<OwnedFd> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn sending(&self, _: Purpose) -> io::Result<()> {
            self.note("sending");
            if self.can_write {
                Ok(())
            } else {
                Err(io::ErrorKind::StorageFull.into())
            }
        }
        fn look_up(&self, _: &Domain) -> io::Result<Vec<IpAddr>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    struct Setup {
        browser: bool,
        known: Known,
        can_write: bool,
    }

    impl Default for Setup {
        fn default() -> Self {
            Self {
                browser: false,
                known: Known::default(),
                can_write: true,
            }
        }
    }

    struct Session {
        _running: Box<dyn Running>,
        news: Receiver<News>,
        seen: Arc<Mutex<Vec<String>>>,
        log: Arc<Mutex<Vec<String>>>,
        directory: tempfile::TempDir,
    }

    impl Setup {
        /// `script` talks over its standard input, as the program does. What it writes to `$heard` is for the test.
        fn start(&self, script: &str) -> Session {
            let directory = tempfile::tempdir().unwrap();
            let program = directory.path().join("program");
            let heard = directory.path().join("heard");
            let text = format!(
                "#!/bin/sh\nexec >&0\nheard={}\n{script}\nexec cat > /dev/null\n",
                heard.display()
            );
            std::fs::write(&program, text).unwrap();
            std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
            let kind = Kind::FortiGate(FortiGate {
                server: "gate.example.com:10443".to_owned().try_into().unwrap(),
                user: if self.browser { "" } else { "eva" }.to_owned(),
                realm: None,
                browser: self.browser,
                domains: Vec::new(),
                certificate: None,
            });
            let profile =
                Profile::new("work".parse().unwrap(), None, Offer::default(), kind).unwrap();
            let password = SecretText::new(SECRET.to_owned());
            let (sender, news) = channel();
            let (seen, log) = (Arc::default(), Arc::<Mutex<Vec<String>>>::default());
            let lines = Arc::clone(&log);
            let driver = OpenConnect::new(program, move |line| {
                lines.lock().unwrap().push(line.to_owned());
            });
            let running = driver
                .start(Start {
                    profile,
                    secrets: Some(Secrets::Texts(BTreeMap::from([(
                        Purpose::Password,
                        password,
                    )]))),
                    known: self.known.clone(),
                    hidden: false,
                    servers: vec!["203.0.113.1:10443".parse().unwrap()],
                    mtu: 1500,
                    outside: Arc::new(Watch {
                        seen: Arc::clone(&seen),
                        can_write: self.can_write,
                    }),
                    news: Teller::new(move |news| sender.send(news).is_ok()),
                })
                .unwrap();
            Session {
                _running: running,
                news,
                seen,
                log,
                directory,
            }
        }
    }

    impl Session {
        fn next(&self) -> News {
            self.news
                .recv_timeout(Duration::from_secs(20))
                .expect("news")
        }

        fn is_stopped(&self) {
            let News::Ended { reason } = self.next() else {
                panic!("it goes on")
            };
            assert!(reason.contains("no reason to say"), "{reason}");
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }

        fn heard(&self) -> String {
            std::fs::read_to_string(self.directory.path().join("heard")).unwrap_or_default()
        }
    }

    #[test]
    fn before_it_is_ready_it_gets_nothing() {
        for word in ["password", "connect", "listen", "browser", "code", "offer"] {
            let session = Setup::default().start(&format!(
                "echo {word}\ntimeout=3\nwhile read -r line; do echo \"$line\" >> \"$heard\"; done"
            ));
            session.is_stopped();
            assert_eq!(session.seen(), Vec::<String>::new(), "{word}");
            assert!(!session.heard().contains("answer"), "{word}");
        }
    }

    #[test]
    fn it_gets_the_password_once_and_only_after_that_is_written_down() {
        let script = "echo ready\nwhile read -r word line; do [ \"$word\" != start ] || break; done\n\
             echo password\nread -r line\necho \"$line\" > \"$heard\"\necho password";
        let session = Setup::default().start(script);
        session.is_stopped();
        assert_eq!(session.seen(), ["sending"]);
        assert_eq!(session.heard(), "answer kept\n");
        let cannot = Setup {
            can_write: false,
            ..Setup::default()
        };
        let session = cannot.start(script);
        let News::Ended { reason } = session.next() else {
            panic!("it goes on")
        };
        assert!(reason.contains("was not sent"), "{reason}");
        assert!(!session.heard().contains("kept"));
    }

    #[test]
    fn a_password_that_may_be_wrong_is_asked_for() {
        let password = std::collections::BTreeSet::from([Purpose::Password]);
        let nothing = std::collections::BTreeSet::new();
        for (refused, sent) in [(&password, &nothing), (&nothing, &password)] {
            let setup = Setup {
                known: Known {
                    refused: refused.clone(),
                    sent: sent.clone(),
                    ..Known::default()
                },
                ..Setup::default()
            };
            let session = setup.start("echo ready\necho password");
            let News::Ask(Question::Text { reason, .. }) = session.next() else {
                panic!("no question")
            };
            assert!(reason.unwrap().contains("not sent again"));
            assert_eq!(session.seen(), Vec::<String>::new());
        }
    }

    #[test]
    fn it_sends_nobody_to_a_place_of_its_own() {
        let evil = "echo ready\necho listen\nread -r line\necho browser https://evil.example/login";
        Setup::default().start(evil).is_stopped();
        let session = Setup {
            browser: true,
            ..Setup::default()
        }
        .start(evil);
        // Another test may hold the port. What counts is the address.
        let News::Ask(Question::Browser { address }) = session.next() else {
            panic!("no question")
        };
        assert_eq!(
            address,
            "https://gate.example.com:10443/remote/saml/start?redirect=1"
        );
    }

    #[test]
    fn a_password_without_an_answer_goes_out_once() {
        // It gets the password and is gone, at every start.
        let session = Setup::default().start(
            "echo ready\nwhile read -r word line; do [ \"$word\" != start ] || break; done\n\
             echo password\nread -r line\necho \"$line\" >> \"$heard\"\nexit 0",
        );
        assert!(matches!(session.next(), News::Lost { .. }));
        let News::Ask(Question::Text { reason, .. }) = session.next() else {
            panic!("no question")
        };
        assert!(reason.unwrap().contains("did not answer"));
        assert_eq!(session.heard(), "answer kept\n");
        assert_eq!(session.seen(), ["sending"]);
    }

    #[test]
    fn nothing_that_it_says_is_in_a_log_or_a_reason() {
        const MARK: &str = "PRIVATE-CONTENT";
        for script in [
            "echo ready\necho log $m",
            "echo ready\necho log fault $m",
            "echo ready\necho log answer $m",
            "echo ready\necho $m",
            "echo ready\necho detail $m\necho ended failed\nexit 0",
            "echo ready\necho detail $m\necho ended $m\nexit 0",
            "echo ready\necho detail $m\necho ended port\nexit 0",
            "echo ready\necho why $m\necho detail $m\necho ended certificate\nexit 0",
            "echo log $m\necho ready\necho nonsense",
        ] {
            let session = Setup::default().start(&format!("m={MARK}\n{script}"));
            let news = session.next();
            assert!(!format!("{news:?}").contains(MARK), "{script}: {news:?}");
            let log = session.log.lock().unwrap().join("\n");
            assert!(!log.contains(MARK), "{script}: {log}");
        }
    }

    #[test]
    fn no_word_fills_the_log() {
        for script in [
            "while echo log answer 200; do :; done",
            "echo ready\nwhile echo nonsense; do :; done",
            "echo ready\nwhile echo signed-in; do :; done",
        ] {
            let session = Setup::default().start(script);
            std::thread::sleep(Duration::from_secs(3));
            let lines = session.log.lock().unwrap().len();
            assert!((1..=200).contains(&lines), "{lines}: {script}");
        }
    }
}
