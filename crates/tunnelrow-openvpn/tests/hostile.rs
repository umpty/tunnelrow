//! Files and messages of somebody who means harm.

#[cfg(test)]
mod hostile {
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, State};
    use tunnelrow_core::import::{Problem, Why};
    use tunnelrow_core::kind::{Answer, News, Protocol, Purpose, Question};
    use tunnelrow_core::profile::{Kind, OpenVpn, SecretText, Secrets};
    use tunnelrow_openvpn::import::read;
    use tunnelrow_openvpn::{Session, Start};

    /// A certificate of nobody, made for this test.
    const CA: &str = include_str!("ca.pem");

    fn file(more: &str) -> String {
        format!("client\nremote 192.0.2.1 1194 udp\n{more}\n<ca>\n{CA}\n</ca>\n")
    }

    fn openvpn(text: &str) -> (OpenVpn, BTreeMap<Purpose, SecretText>, Vec<(String, Why)>) {
        let read = read("a".parse().unwrap(), None, text.as_bytes(), &|_| None).unwrap();
        let (Kind::OpenVpn(openvpn), Secrets::Texts(texts)) = (read.profile.kind, read.secrets)
        else {
            panic!("another kind")
        };
        let left = read
            .left_out
            .into_iter()
            .map(|left| (left.key, left.why))
            .collect();
        (*openvpn, texts, left)
    }

    fn problem(more: &str) -> Problem {
        read("a".parse().unwrap(), None, file(more).as_bytes(), &|_| None)
            .unwrap_err()
            .problem
    }

    #[test]
    fn a_file_runs_nothing_and_opens_nothing() {
        let (_, _, left) = openvpn(&file(
            "up /bin/evil\nroute-up \"/bin/sh -c x\"\nplugin x.so\nfrobnicate 1\nlog /etc/passwd\n# up x",
        ));
        let whys: Vec<Why> = left.iter().map(|(_, why)| *why).collect();
        assert_eq!(
            whys,
            [
                Why::Script,
                Why::Script,
                Why::Script,
                Why::Unknown,
                Why::Elsewhere
            ]
        );
        assert_eq!(problem("key /etc/shadow"), Problem::OtherFile("key"));
        for bad in [
            "dev tap0",
            "secret x",
            "fragment 1300",
            "http-proxy h 1",
            "auth MD5",
            "pkcs12 x",
            "data-ciphers BF-CBC:DES-CBC",
        ] {
            assert!(matches!(problem(bad), Problem::Unsupported(_)), "{bad}");
        }
        for bad in [
            "remote 0.0.0.0",
            "remote a.example 0",
            "remote a b c d",
            "<tls-crypt>\nxx\n</tls-crypt>",
            "<cert>\nx\n</cert>",
            "<key>",
            "<evil>\n</evil>",
        ] {
            problem(bad);
        }
    }

    #[test]
    fn a_file_says_what_it_needs() {
        let (openvpn, texts, _) = openvpn(&file(
            "remote b.example\nremote c.example 443 tcp\nauth-user-pass\ncipher AES-256-CBC\nauth SHA512\nroute 10.0.0.0 255.0.0.0\npull-filter ignore \"redirect-gateway\"\n<auth-user-pass>\neva\nsecret\n</auth-user-pass>",
        ));
        assert_eq!(
            (openvpn.remotes.len(), openvpn.protocol),
            (2, Protocol::Udp)
        );
        assert_eq!(openvpn.user.as_deref(), Some("eva"));
        assert_eq!(texts[&Purpose::Password].text(), "secret");
        assert_eq!(openvpn.ciphers.last().unwrap(), "AES-256-CBC");
        assert_eq!((openvpn.options.len(), openvpn.ignored.len()), (1, 1));
        assert!(!format!("{texts:?}").contains("secret"));
    }

    fn session(more: &str) -> Session {
        let (openvpn, texts, _) = openvpn(&file(more));
        Session::new(Start {
            profile: &openvpn,
            texts: &texts,
            servers: vec![
                "192.0.2.1:1194".parse().unwrap(),
                "192.0.2.2:1194".parse().unwrap(),
            ],
        })
        .unwrap()
    }

    fn text(text: &str) -> Answer {
        Answer::Text {
            text: SecretText::new(text.to_owned()),
            keep: false,
        }
    }

    #[test]
    fn it_asks_before_it_says_anything_to_a_server() {
        let mut session = session("auth-user-pass\nstatic-challenge \"Code\" 0");
        let now = Instant::now() + Duration::from_secs(1);
        let mut actions = Vec::new();
        session.tick(now, &mut actions);
        for (asked, answer) in [(Purpose::User, "eva"), (Purpose::Password, "x")] {
            let Some(Action::Tell(News::Ask(Question::Text { purpose, .. }))) = actions.pop()
            else {
                panic!("a question")
            };
            assert_eq!(
                (purpose, session.health(now).state, actions.len()),
                (asked, State::Asks, 0)
            );
            session.answer(text(answer), now, &mut actions);
        }
        assert_eq!(
            actions,
            [Action::Tell(News::Ask(Question::Code {
                text: "Code".to_owned()
            }))]
        );
        actions.clear();
        session.answer(text("1"), now, &mut actions);
        assert!(matches!(actions[..], [Action::Send { .. }]));
        session.tick(now + Duration::from_secs(1), &mut actions);
        assert_eq!(session.health(now).state, State::Connecting);
    }

    #[test]
    fn a_silent_server_makes_room_for_the_next_and_the_pauses_grow() {
        let mut session = session("");
        let mut now = Instant::now() + Duration::from_secs(1);
        let (mut order, mut sent) = (Vec::new(), 0);
        for _ in 0..20 * 60 * 5 {
            let mut actions = Vec::new();
            session.tick(now, &mut actions);
            for action in actions {
                if let Action::Send { to, .. } = action {
                    sent += 1;
                    if order.last() != Some(&to) {
                        order.push(to);
                    }
                }
            }
            now += Duration::from_millis(200);
        }
        assert!(order.len() > 10 && order.len() < 60, "{}", order.len());
        assert!(sent < 400, "{sent}");
    }

    proptest! {
        #[test]
        fn no_file_breaks_the_reader(text in "\\PC{0,200}", lines in proptest::collection::vec("(remote|proto|ca|<ca>|</ca>|cipher|route|auth|dev|key-direction|verify-x509-name|tls-auth)( [a-z0-9\"'.:/-]{0,9}){0,4}", 0..12)) {
            let _ = read("a".parse().unwrap(), None, text.as_bytes(), &|_| None);
            let _ = read("a".parse().unwrap(), None, file(&lines.join("\n")).as_bytes(), &|_| None);
        }

        #[test]
        fn no_message_breaks_a_session(messages in proptest::collection::vec((0_u8..12, 0_u8..8, proptest::collection::vec(any::<u8>(), 0..90)), 0..30)) {
            let mut session = session("");
            let now = Instant::now() + Duration::from_secs(1);
            let mut actions = Vec::new();
            session.tick(now, &mut actions);
            let server = "192.0.2.1:1194".parse().unwrap();
            // A server that answers rightly at first, so that what follows is looked at.
            let Some(Action::Send { data, .. }) = actions.first() else { panic!("a first message") };
            let reset = [&[8 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0][..], &data[1..9], &[0, 0, 0, 0]].concat();
            session.inbound(&reset, server, now, &mut actions);
            for (kind, key, rest) in messages {
                let message = [&[kind << 3 | key, 1, 2, 3, 4, 5, 6, 7, 8][..], &rest].concat();
                session.inbound(&message, server, now, &mut actions);
                session.inbound(&rest, server, now, &mut actions);
            }
            session.tick(now + Duration::from_secs(5), &mut actions);
            prop_assert!(!actions.iter().any(|action| matches!(action, Action::Receive(_) | Action::Tell(News::Offer(_)))));
        }
    }
}
