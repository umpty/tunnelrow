#![no_main]
//! Messages before any keys are agreed on. Each begins with its length.

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::{Action, Adapter};
use tunnelrow_core::kind::{News, Protocol};
use tunnelrow_core::profile::Kind;
use tunnelrow_openvpn::{Session, Start, import};

const FILE: &str = concat!(
    "client\nremote 192.0.2.1 1194\n<ca>\n",
    include_str!("../../crates/tunnelrow-openvpn/tests/ca.pem"),
    "\n</ca>\n"
);

fuzz_target!(|data: &[u8]| {
    let read = import::read("a".parse().unwrap(), None, FILE.as_bytes(), &|_| None).unwrap();
    let Kind::OpenVpn(profile) = read.profile.kind else {
        unreachable!()
    };
    let server = "192.0.2.1:1194".parse().unwrap();
    let mut session = Session::new(Start {
        profile: &profile,
        texts: &BTreeMap::new(),
        servers: vec![(server, Protocol::Udp)],
    })
    .unwrap();
    let mut now = Instant::now() + Duration::from_secs(1);
    let mut actions = Vec::new();
    session.tick(now, &mut actions);
    let Some(Action::Send { data: first, .. }) = actions.first() else {
        unreachable!()
    };
    let reset = [
        &[8 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0][..],
        &first[1..9],
        &[0, 0, 0, 0],
    ]
    .concat();
    session.inbound(&reset, server, now, &mut actions);
    let mut rest = data;
    while let [length, more @ ..] = rest {
        let (message, more) = more.split_at(usize::from(*length).min(more.len()));
        // The first byte of a message is any. The session after it is the right one.
        if let [kind, body @ ..] = message {
            let message = [&[*kind, 1, 2, 3, 4, 5, 6, 7, 8][..], body].concat();
            session.inbound(&message, server, now, &mut actions);
        }
        now += Duration::from_millis(300);
        session.tick(now, &mut actions);
        rest = more;
    }
    let opens =
        |action: &Action| matches!(action, Action::Receive(_) | Action::Tell(News::Offer(_)));
    assert!(!actions.iter().any(opens));
});
