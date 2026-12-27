//! Asking from which address a VPN lets traffic out. Only when somebody asks for it.

use super::{DNS_PORT, Instant, Output, Reply, Service, SocketAddr, SyncSender, dns, threads};
use std::net::Ipv4Addr;
use std::time::Duration;
use tunnelrow_core::text::Name;

/// A public DNS server that answers this name with the address of whoever asks.
const SERVER: Ipv4Addr = Ipv4Addr::new(208, 67, 222, 222);
const NAME: &str = "myip.opendns.com";
const PATIENCE: Duration = Duration::from_secs(5);

pub(super) struct Waiting {
    id: u16,
    since: Instant,
    reply: SyncSender<Reply>,
}

fn refuse(reply: &SyncSender<Reply>, reason: &str) {
    // Whoever asked may be gone.
    let _ = reply.send(Reply::Refused {
        reason: reason.to_owned(),
    });
}

impl Service {
    pub(super) fn ask_exit(
        &mut self,
        name: &Name,
        reply: SyncSender<Reply>,
        output: &mut Vec<Output>,
    ) {
        let Some(tunnel) = self.id(name).filter(|_| self.store.on().contains(name)) else {
            return refuse(&reply, "it is not switched on");
        };
        let (Ok(domain), id, now) = (NAME.parse(), threads::random(), Instant::now()) else {
            return refuse(&reply, "the question could not be made");
        };
        let server = SocketAddr::new(SERVER.into(), DNS_PORT);
        match self
            .engine
            .ask(tunnel, server, &dns::ask(id, &domain, dns::A), now, output)
        {
            Some(ticket) => drop(self.exits.insert(
                ticket,
                Waiting {
                    id,
                    since: now,
                    reply,
                },
            )),
            None => refuse(&reply, "it does not carry traffic to the internet"),
        }
    }

    pub(super) fn found_exit(&mut self, ticket: u16, data: &[u8]) {
        let Some(waiting) = self.exits.get(&ticket) else {
            return;
        };
        let found = NAME
            .parse()
            .ok()
            .and_then(|domain| dns::addresses(data, waiting.id, &domain, dns::A));
        let Some(found) = found else {
            return;
        };
        match found
            .ok()
            .and_then(|addresses| addresses.into_iter().next())
        {
            Some(address) => drop(waiting.reply.send(Reply::Exit { address })),
            None => refuse(&waiting.reply, "the server gave no address"),
        }
        self.exits.remove(&ticket);
        self.engine.forget(ticket);
    }

    pub(super) fn forget_exits(&mut self, now: Instant) {
        let engine = &mut self.engine;
        self.exits.retain(|ticket, waiting| {
            let keep = now.duration_since(waiting.since) < PATIENCE;
            if !keep {
                engine.forget(*ticket);
                refuse(&waiting.reply, "no answer");
            }
            keep
        });
    }
}
