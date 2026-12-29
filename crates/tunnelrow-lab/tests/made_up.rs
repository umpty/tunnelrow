//! A kind of VPN with a driver, on the router and without a service.

#[cfg(test)]
mod made_up {
    use std::io::{Error, ErrorKind, Result};
    use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, Health, State};
    use tunnelrow_core::engine::{Engine, NEAR4, Output};
    use tunnelrow_core::kind::{
        Answer, Driver, Known, News, Outside, Purpose, Question, Remote, Running, Start, Teller,
    };
    use tunnelrow_core::packet;
    use tunnelrow_core::plan::{Active, plan};
    use tunnelrow_core::profile::{Kind, MadeUp as Settings, Offer, Profile, SecretText};
    use tunnelrow_core::text::Domain;
    use tunnelrow_lab::made_up::{MadeUp, PASSWORD, offer};

    struct Nowhere;

    impl Outside for Nowhere {
        fn udp(&self, _: SocketAddr) -> Result<UdpSocket> {
            Err(Error::from(ErrorKind::Unsupported))
        }
        fn tcp(&self, _: SocketAddr, _: Duration) -> Result<TcpStream> {
            Err(Error::from(ErrorKind::Unsupported))
        }
        #[cfg(unix)]
        fn later(&self, _: SocketAddr) -> Result<std::os::fd::OwnedFd> {
            Err(Error::from(ErrorKind::Unsupported))
        }
        fn sending(&self, _: Purpose) -> Result<()> {
            Ok(())
        }
        fn look_up(&self, _: &Domain) -> Result<Vec<IpAddr>> {
            Err(Error::from(ErrorKind::Unsupported))
        }
    }

    fn start() -> (Box<dyn Running>, Receiver<News>) {
        let kind = Kind::MadeUp(Settings {
            user: "eva".to_owned(),
        });
        let profile = Profile::new("work".parse().unwrap(), None, Offer::default(), kind).unwrap();
        let (sender, news) = channel();
        let start = Start {
            known: Known::default(),
            hidden: false,
            profile,
            secrets: None,
            servers: Vec::new(),
            mtu: 1500,
            outside: Arc::new(Nowhere),
            news: Teller::new(move |news| sender.send(news).is_ok()),
        };
        (MadeUp.start(start).unwrap(), news)
    }

    fn next(news: &Receiver<News>) -> News {
        news.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    fn text(text: &str) -> Answer {
        Answer::Text {
            text: SecretText::new(text.to_owned()),
            keep: false,
        }
    }

    #[test]
    fn a_wrong_password_is_asked_again_and_never_repeated() {
        let (mut running, news) = start();
        assert!(matches!(next(&news), News::Ask(_)));
        running.answer(text("wrong"));
        assert_eq!(next(&news), News::Refused(Purpose::Password));
        assert!(matches!(next(&news), News::Ask(_)));
        assert!(news.recv_timeout(Duration::from_millis(100)).is_err());
        running.answer(Answer::Cancel {});
        assert!(matches!(next(&news), News::Ended { .. }));
    }

    #[test]
    fn a_packet_goes_through_with_the_address_that_came_later() {
        let (mut running, news) = start();
        let now = Instant::now();
        let mut engine = Engine::default();
        let id = engine
            .add(Box::new(Remote::default()), Offer::default(), None, 1500)
            .unwrap();
        next(&news);
        running.answer(text(PASSWORD));
        for last in [2, 3] {
            let News::Offer(offered) = next(&news) else {
                panic!("an offer")
            };
            assert_eq!(offered, offer(last));
            offered.check().unwrap();
            engine.offer(id, offered.clone(), 1500).unwrap();
            engine.set_state(id, State::Up, now);
            assert_eq!(engine.mtu(id), Some(1400));
            let name = "work".parse().unwrap();
            let active = Active {
                name: &name,
                offer: &offered,
                lost: false,
                on: true,
            };
            let table = plan(
                &tunnelrow_core::settings::Settings::default(),
                &[active],
                &[],
            );
            engine.arrange(table, [(name.clone(), id)].into(), Vec::new());

            let (from, to) = (SocketAddr::new(NEAR4.into(), 4000), "10.66.1.1:7");
            let sent = packet::datagram(from, to.parse().unwrap(), b"hello").unwrap();
            let mut output = Vec::new();
            engine.near(sent, now, &mut output);
            let Some(Output::Hand { tunnel, data }) = output.pop() else {
                panic!("a packet for the driver")
            };
            let source = packet::parse(&data).unwrap().source;
            assert_eq!((tunnel, source), (id, offered.addresses[0]));
            running.packet(&data);
            let News::Packet(back) = next(&news) else {
                panic!("a packet")
            };
            engine.handed(id, back, now, &mut output);
            let Some(Output::Near(back)) = output.pop() else {
                panic!("a packet for the program")
            };
            assert!(packet::intact(&back));
            assert_eq!(
                packet::parse(&back).unwrap().destination,
                IpAddr::from(NEAR4)
            );
            running.renew();
            assert_eq!(next(&news), News::Connecting);
        }
    }

    /// An adapter that asks for a code, and takes what it gets as its address.
    struct Asking(State);

    impl Adapter for Asking {
        fn outbound(&mut self, _: &[u8], _: IpAddr, _: Instant, _: &mut Vec<Action>) -> bool {
            true
        }
        fn inbound(&mut self, _: &[u8], _: SocketAddr, _: Instant, _: &mut Vec<Action>) {}
        fn tick(&mut self, _: Instant, actions: &mut Vec<Action>) {
            if self.0 == State::Connecting {
                self.0 = State::Asks;
                let text = "code".to_owned();
                actions.push(Action::Tell(News::Ask(Question::Code {
                    text,
                    reason: None,
                })));
            }
        }
        fn renew(&mut self) {}
        fn overhead(&self) -> u16 {
            40
        }
        fn step(&self) -> u16 {
            16
        }
        fn health(&self, _: Instant) -> Health {
            Health {
                state: self.0,
                agreed: None,
            }
        }
        fn servers(&self) -> Vec<SocketAddr> {
            vec!["192.0.2.1:500".parse().unwrap()]
        }
        fn answer(&mut self, answer: Answer, _: Instant, actions: &mut Vec<Action>) {
            let Answer::Text { text, .. } = answer else {
                return;
            };
            self.0 = State::Up;
            actions.push(Action::Tell(News::Offer(offer(
                text.text().parse().unwrap(),
            ))));
        }
        fn close(&mut self, _: Instant, actions: &mut Vec<Action>) {
            let to = self.servers()[0];
            let data = b"bye".to_vec();
            actions.extend([Action::Send { to, data }, Action::Receive(vec![1])]);
        }
    }

    #[test]
    fn an_adapter_asks_learns_and_says_goodbye() {
        let (mut engine, now, mut output) = (Engine::default(), Instant::now(), Vec::new());
        let adapter = Box::new(Asking(State::Connecting));
        let id = engine.add(adapter, Offer::default(), None, 1500).unwrap();
        engine.tick(now, &mut output);
        assert!(matches!(
            output.pop(),
            Some(Output::Tell {
                news: News::Ask(_),
                ..
            })
        ));
        assert_eq!(engine.health(id, now).unwrap().state, State::Asks);
        engine.answer(id, text("9"), now, &mut output);
        let Some(Output::Tell {
            news: News::Offer(offered),
            ..
        }) = output.pop()
        else {
            panic!("an offer")
        };
        engine.offer(id, offered, 1500).unwrap();
        // 1400 is asked for, and there is room for more than that.
        assert_eq!(engine.mtu(id), Some(1400));
        engine.close(id, now, &mut output);
        assert!(matches!(&output[..], [Output::Far { data, .. }] if data == b"bye"));
        assert_eq!(engine.health(id, now).unwrap().state, State::Ended);
    }

    #[test]
    fn nothing_leaves_before_it_is_connected() {
        let mut engine = Engine::default();
        let id = engine
            .add(Box::new(Remote::default()), offer(2), None, 1500)
            .unwrap();
        let name: tunnelrow_core::text::Name = "work".parse().unwrap();
        let offered = offer(2);
        let active = Active {
            name: &name,
            offer: &offered,
            lost: false,
            on: true,
        };
        let table = plan(
            &tunnelrow_core::settings::Settings::default(),
            &[active],
            &[],
        );
        engine.arrange(table, [(name.clone(), id)].into(), Vec::new());
        let from = SocketAddr::new(NEAR4.into(), 4000);
        let sent = packet::datagram(from, "10.66.1.1:7".parse().unwrap(), b"hello").unwrap();
        let mut output = Vec::new();
        engine.near(sent, Instant::now(), &mut output);
        assert_eq!(output, []);
    }
}
