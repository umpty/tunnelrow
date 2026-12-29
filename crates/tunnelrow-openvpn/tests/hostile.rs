//! Files and messages of somebody who means harm.

#[cfg(test)]
mod hostile {
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};
    use tunnelrow_core::adapter::{Action, Adapter, State};
    use tunnelrow_core::import::{Problem, Why};
    use tunnelrow_core::kind::{Answer, News, Protocol, Purpose, Question};
    use tunnelrow_core::profile::{Kind, Offer, OpenVpn, Remote, SecretText, Secrets};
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
            "up /bin/evil\nroute-up \"/bin/sh -c x\"\nclient-connect x.so\nfrobnicate 1\nlog /etc/passwd\n# up x",
        ));
        let whys: Vec<Why> = left.iter().map(|(_, why)| *why).collect();
        assert_eq!(
            whys,
            [
                Why::Script,
                Why::Script,
                Why::Script,
                Why::Unknown,
                Why::Elsewhere,
                Why::Warning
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
            // Checks of the server that nobody would do.
            "tls-verify \"/etc/openvpn/verify-cn server.example\"",
            "tls-export-cert /tmp",
            "plugin x.so",
            "remote-cert-tls client",
            "remote-cert-tls",
            "remote-cert-eku 1.3.6.1.5.5.7.3.2",
            "remote-cert-eku \"TLS Web Client Authentication\"",
            "remote-cert-ku a0",
            "verify-hash 00",
            "capath /etc/ssl",
            "x509-username-field ext:subjectAltName",
            "tls-remote server",
            "ns-cert-type client",
            "tls-cert-profile suiteb",
            "x509-track +CN",
            "socks-proxy h 1",
            "pkcs11-id x",
            "cryptoapicert THUMB:00",
            "setenv opt tls-verify x",
            "setenv opt remote-cert-tls client",
            // Keys that would be shown line by line.
            "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef",
        ] {
            let problem = problem(bad);
            let is_refused = matches!(problem, Problem::Unsupported(_) | Problem::Program(_));
            assert!(is_refused, "{bad}");
        }
        for bad in [
            "remote 0.0.0.0",
            "remote a.example 0",
            "remote a b c d",
            "<tls-crypt>\nxx\n</tls-crypt>",
            "<cert>\nx\n</cert>",
            "<key>",
            "<evil>\n</evil>",
            "<connection>\nremote b.example",
            "<connection>\n</connection>",
            "</connection>",
            "crl-verify /etc/list dir",
            "<crl-verify>\n</crl-verify>",
            "pull-filter drop x",
            "verify-x509-name x other",
            "tls-version-min 1.4",
        ] {
            problem(bad);
        }
    }

    #[test]
    fn an_option_inside_itself_has_an_end() {
        let deep = "setenv opt ".repeat(90_000) + "tls-verify x";
        let (_, _, left) = openvpn(&file(&deep));
        assert_eq!(left.len(), 1);
    }

    #[test]
    fn a_fallback_comes_behind_what_is_there() {
        for (more, wanted) in [
            (
                "data-ciphers-fallback AES-256-CBC",
                "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
            ),
            (
                "data-ciphers-fallback AES-256-CBC\ndata-ciphers AES-128-GCM",
                "AES-128-GCM:AES-256-CBC",
            ),
            (
                "data-ciphers AES-128-GCM\ndata-ciphers-fallback AES-256-CBC",
                "AES-128-GCM:AES-256-CBC",
            ),
            (
                "cipher AES-128-CBC\ndata-ciphers-fallback AES-256-CBC",
                "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC:AES-256-CBC",
            ),
            ("data-ciphers-fallback AES-256-GCM", ""),
        ] {
            assert_eq!(openvpn(&file(more)).0.ciphers.join(":"), wanted, "{more}");
        }
    }

    #[test]
    fn a_route_that_cannot_be_read_is_named() {
        for (route, count) in [
            ("route intranet.example 255.255.255.255", 1),
            ("route vpn_gateway", 1),
            ("route 10.0.0.0 255.0.255.0", 1),
            ("route-ipv6 intranet.example/64", 1),
            ("route 10.0.0.0 255.0.0.0 vpn_gateway 5", 0),
            ("route 10.0.0.1", 0),
            ("route 10.0.0.1 default", 0),
            ("route-ipv6 fd00::/8", 0),
        ] {
            let (_, _, left) = openvpn(&file(&format!("remote-cert-tls server\n{route}")));
            assert_eq!(left.len(), count, "{route}: {left:?}");
        }
    }

    #[test]
    fn what_is_missing_is_said_with_what_to_do() {
        let text = |text: &str| read("a".parse().unwrap(), None, text.as_bytes(), &|_| None);
        let told = text("client\nremote a.example").unwrap_err().to_string();
        assert!(told.contains("<ca>"), "{told}");
        let told = problem("tls-verify /bin/x").to_string();
        assert!(told.contains("verify-x509-name"), "{told}");
    }

    #[test]
    fn a_file_says_what_it_needs() {
        let (openvpn, texts, _) = openvpn(&file(
            "remote b.example\nremote c.example 443 tcp\nauth-user-pass\ncipher AES-256-CBC\nauth SHA512\nroute 10.0.0.0 255.0.0.0\npull-filter ignore \"redirect-gateway\"\n<auth-user-pass>\neva\nsecret\n</auth-user-pass>",
        ));
        assert_eq!(openvpn.remotes.len(), 3);
        assert_eq!(openvpn.user.as_deref(), Some("eva"));
        assert_eq!(texts[&Purpose::Password].text(), "secret");
        assert_eq!(openvpn.ciphers.last().unwrap(), "AES-256-CBC");
        assert_eq!((openvpn.options.len(), openvpn.filters.len()), (1, 1));
        assert!(!format!("{texts:?}").contains("secret"));
    }

    #[test]
    fn each_connection_has_its_own_way_and_the_rest_from_the_file() {
        let servers = |more: &str| -> Vec<String> {
            let text = format!("client\n{more}\n<ca>\n{CA}\n</ca>\n");
            let (openvpn, _, _) = openvpn(&text);
            let show = |remote: &Remote| format!("{:?} {}", remote.protocol, remote.endpoint);
            openvpn.remotes.iter().map(show).collect()
        };
        assert_eq!(
            servers(
                "<connection>\nremote a.example 1194\nproto tcp\n</connection>\n<connection>\nproto udp\nport 53\nremote b.example\n</connection>\n<connection>\nremote c.example 443 tcp-client\nproto udp\n</connection>\nremote d.example\nproto tcp\nport 99"
            ),
            [
                "Tcp a.example:1194",
                "Udp b.example:53",
                "Udp c.example:443",
                "Tcp d.example:99"
            ]
        );
        assert_eq!(
            servers("remote a.example\nremote a.example 1194 udp"),
            ["Udp a.example:1194"]
        );
        let (openvpn, _, left) =
            openvpn(&file("remote 192.0.2.1 1194 tcp\nremote-cert-tls server"));
        assert_eq!(openvpn.remotes.len(), 1);
        assert_eq!(left, [("remote 192.0.2.1:1194".to_owned(), Why::Warning)]);
    }

    #[test]
    fn a_file_is_warned_about_when_any_server_would_do() {
        let warns = |more: &str| {
            let (_, _, left) = openvpn(&file(more));
            left.iter().filter(|(_, why)| *why == Why::Warning).count()
        };
        assert_eq!(warns(""), 1);
        for more in [
            "remote-cert-tls server",
            "verify-x509-name a name",
            "setenv opt verify-x509-name a name",
        ] {
            assert_eq!(warns(more), 0, "{more}");
        }
        assert_eq!(
            warns("remote-cert-tls server\nredirect-gateway def1 block-local"),
            1
        );
        let (_, _, left) = openvpn(&file(
            "setenv UV_ID 1\nsetenv opt frobnicate\nremote-cert-tls server",
        ));
        assert_eq!(left, [("frobnicate".to_owned(), Why::Unknown)]);
    }

    #[test]
    fn a_file_says_what_it_holds_before_anybody_connects() {
        let offer = |more: &str| {
            let read = read("a".parse().unwrap(), None, file(more).as_bytes(), &|_| None);
            read.unwrap().profile.offer
        };
        assert_eq!(offer(""), Offer::default());
        let got =
            offer("redirect-gateway def1\nroute 10.0.0.0 255.0.0.0\ndhcp-option DNS 10.0.0.1");
        assert_eq!(
            (got.networks.len(), got.dns.len(), got.addresses.len()),
            (2, 1, 0)
        );
    }

    fn session(more: &str) -> Session {
        let (openvpn, texts, _) = openvpn(&file(more));
        let server = |text: &str| (text.parse().unwrap(), Protocol::Udp);
        Session::new(Start {
            profile: &openvpn,
            texts: &texts,
            servers: vec![server("192.0.2.1:1194"), server("192.0.2.2:1194")],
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
                text: "Code".to_owned(),
                reason: None,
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
