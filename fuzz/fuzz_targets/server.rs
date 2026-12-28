#![no_main]
//! A server with the right papers that says and sends anything once keys are agreed on. The first line is what it
//! pushes. In the others, "=" begins a packet and anything else is a message.

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::{Action, Adapter};
use tunnelrow_core::kind::{Answer, News, Protocol};
use tunnelrow_core::profile::{Kind, SecretText};
use tunnelrow_openvpn::lab::{Papers, Server, Setup};
use tunnelrow_openvpn::{Session, Start, import};

static PAPERS: LazyLock<Papers> = LazyLock::new(|| Papers::new("server"));

fn settle(session: &mut Session, server: &mut Server, now: Instant, mut actions: Vec<Action>) {
    for _ in 0..100 {
        let mut next = Vec::new();
        for action in actions {
            match action {
                Action::Send { to, data } => {
                    for back in server.take(&data) {
                        session.inbound(&back, to, now, &mut next);
                    }
                }
                Action::Tell(News::Offer(offer)) => assert!(offer.networks.len() <= 5000),
                Action::Tell(News::Ask(_)) => {
                    let text = SecretText::new("x".to_owned());
                    session.answer(Answer::Text { text, keep: false }, now, &mut next);
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return;
        }
        actions = next;
    }
}

fuzz_target!(|data: &[u8]| {
    let mut lines = data.split(|byte| *byte == b'\n');
    let push = String::from_utf8_lossy(lines.next().unwrap_or_default()).into_owned();
    let file = format!(
        "client\nremote 192.0.2.1 1194\n<ca>\n{}\n</ca>\n",
        PAPERS.authority
    );
    let read = import::read("a".parse().unwrap(), None, file.as_bytes(), &|_| None).unwrap();
    let Kind::OpenVpn(profile) = read.profile.kind else {
        unreachable!()
    };
    let place = "192.0.2.1:1194".parse().unwrap();
    let mut session = Session::new(Start {
        profile: &profile,
        texts: &BTreeMap::new(),
        servers: vec![(place, Protocol::Udp)],
    })
    .unwrap();
    let mut server = Server::new(&Setup {
        certificate: &PAPERS.certificate,
        key: &PAPERS.key,
        hidden: None,
        push: &push,
        old: false,
    });
    let mut now = Instant::now() + Duration::from_secs(1);
    let mut actions = Vec::new();
    session.tick(now, &mut actions);
    settle(&mut session, &mut server, now, actions);
    for line in lines.take(50) {
        let datagrams = match line {
            [b'=', packet @ ..] => server.send(packet).into_iter().collect(),
            text => server.say(&String::from_utf8_lossy(text)),
        };
        let mut actions = Vec::new();
        for datagram in datagrams {
            session.inbound(&datagram, place, now, &mut actions);
        }
        settle(&mut session, &mut server, now, actions);
        now += Duration::from_secs(3);
        let mut actions = Vec::new();
        session.tick(now, &mut actions);
        settle(&mut session, &mut server, now, actions);
    }
});
