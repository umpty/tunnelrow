//! L2TP over `IPsec` as an adapter. The protocol itself is in the crates `tunnelrow-l2tp` and `tunnelrow-ipsec`.

use crate::adapter::{Action, Adapter, Health, State};
use crate::kind::{Answer, News, Purpose, Question};
use crate::profile::{BadProfile, Endpoint, Offer, SecretText};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tunnelrow_ipsec::Fault as Ipsec;
use tunnelrow_ipsec::{SHARED, START};
use tunnelrow_l2tp::{Client, Config, Fault, Output, Secret, State as Stage};

const LONGEST: usize = 255;
/// A server that allows one connection for each user refuses the right password while it still holds the last one.
/// Few tries, because an account can be locked by them.
const AGAIN: [Duration; 2] = [Duration::from_secs(15), Duration::from_secs(45)];

/// What the user says about such a VPN. The server only tells an address and its DNS servers, so the networks are in
/// the offer of the profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2tp {
    /// Always with port 500, where it starts.
    pub server: Endpoint,
    pub user: String,
    /// How this side calls itself, for a server that finds the shared secret by a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_name: Option<String>,
    /// Takes ciphers that can be broken, when the server knows nothing better.
    #[serde(default)]
    pub old_ciphers: bool,
}

impl L2tp {
    pub(crate) fn check(&self, offer: &Offer) -> Result<(), BadProfile> {
        let port = match &self.server {
            Endpoint::Address(address) => address.port(),
            Endpoint::Name(_, port) => *port,
        };
        let fits = |text: &str| {
            !text.is_empty() && text.len() <= LONGEST && !text.chars().any(char::is_control)
        };
        if port != START {
            return Err(BadProfile::NoPeer);
        }
        if !fits(&self.user) || !self.local_name.as_deref().is_none_or(fits) {
            return Err(BadProfile::User);
        }
        if offer.networks.is_empty() {
            return Err(BadProfile::NoNetwork);
        }
        Ok(())
    }

    pub(crate) fn servers(&self) -> [Endpoint; 2] {
        [START, SHARED].map(|port| match &self.server {
            Endpoint::Address(address) => Endpoint::Address(SocketAddr::new(address.ip(), port)),
            Endpoint::Name(name, _) => Endpoint::Name(name.clone(), port),
        })
    }
}

pub struct Device {
    settings: L2tp,
    promised: Offer,
    texts: BTreeMap<Purpose, SecretText>,
    server: IpAddr,
    local: IpAddr,
    mtu: u16,
    client: Option<Client>,
    told: Option<Stage>,
    /// What the user is asked, since nothing goes on without it.
    asked: Option<Purpose>,
    ended: bool,
    /// The password worked before, so a server that refuses it may mean something else.
    proven: bool,
    refused: usize,
    /// Not before this.
    pause: Option<Instant>,
}

impl Device {
    /// `promised` is what the user says that is behind it. `local` is the address that this machine has towards the
    /// server, and `outer` the largest packet on the way there.
    pub fn new(
        settings: L2tp,
        promised: Offer,
        texts: BTreeMap<Purpose, SecretText>,
        server: IpAddr,
        local: IpAddr,
        outer: u16,
    ) -> Self {
        let headers = if server.is_ipv6() { 48 } else { 28 };
        let added = headers + Client::overhead(settings.old_ciphers);
        Self {
            proven: texts.contains_key(&Purpose::Password),
            refused: 0,
            pause: None,
            settings,
            promised,
            texts,
            server,
            local,
            mtu: outer.saturating_sub(added).max(576),
            client: None,
            told: None,
            asked: None,
            ended: false,
        }
    }

    fn ask(&mut self, purpose: Purpose, actions: &mut Vec<Action>) {
        self.client = None;
        self.told = None;
        self.asked = Some(purpose);
        self.texts.remove(&purpose);
        let user = (purpose == Purpose::Password).then(|| self.settings.user.clone());
        actions.push(Action::Tell(News::Ask(Question::Text { purpose, user })));
    }

    /// Connects as soon as everything is known that it takes.
    fn begin(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let secret = |purpose| {
            let text = self.texts.get(&purpose)?;
            Some(Secret::new(text.text().as_bytes().to_vec()))
        };
        let (shared, password) = match (secret(Purpose::SharedSecret), secret(Purpose::Password)) {
            (Some(shared), Some(password)) => (shared, password),
            (None, _) => return self.ask(Purpose::SharedSecret, actions),
            (_, None) => return self.ask(Purpose::Password, actions),
        };
        let config = Config {
            server: self.server,
            local: self.local,
            secret: shared,
            name: self.settings.local_name.clone(),
            user: self.settings.user.clone(),
            password,
            weak: self.settings.old_ciphers,
            mtu: self.mtu,
        };
        self.client = Some(Client::new(config, now));
        actions.push(Action::Tell(News::Connecting));
    }

    fn pass(output: Vec<Output>, actions: &mut Vec<Action>) {
        actions.extend(output.into_iter().map(|output| match output {
            Output::Send { to, data } => Action::Send { to, data },
            Output::Receive(packet) => Action::Receive(packet),
        }));
    }

    /// Tells what is new.
    fn tell(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let Some(state) = self.client.as_ref().map(Client::state) else {
            return;
        };
        if self.told.as_ref() == Some(state) {
            return;
        }
        let state = state.clone();
        self.told = Some(state.clone());
        match state {
            Stage::Up(given) => {
                self.proven = true;
                self.refused = 0;
                actions.push(Action::Tell(News::Offer(Offer {
                    addresses: vec![given.address.into()],
                    dns: given.dns.into_iter().map(IpAddr::from).collect(),
                    mtu: Some(given.mtu),
                    ..self.promised.clone()
                })));
            }
            // Whoever has another secret does not say so, but falls silent. The one that was kept may well be right.
            Stage::Refused(Fault::Ipsec(Ipsec::Secret)) => {
                self.ask(Purpose::SharedSecret, actions);
            }
            Stage::Refused(Fault::Password) if self.proven && self.refused < AGAIN.len() => {
                let wait = AGAIN[self.refused];
                self.refused += 1;
                self.pause = Some(now + wait);
                self.client = None;
                self.told = None;
                let reason = format!(
                    "the server refuses the password that worked before. It may still hold the last connection. It is tried again in {} seconds",
                    wait.as_secs()
                );
                actions.push(Action::Tell(News::Problem { reason }));
            }
            Stage::Refused(Fault::Password) => {
                actions.push(Action::Tell(News::Refused(Purpose::Password)));
                self.ask(Purpose::Password, actions);
            }
            Stage::Refused(fault) => {
                self.ended = true;
                self.client = None;
                actions.push(Action::Tell(News::Ended {
                    reason: fault.to_string(),
                }));
            }
            Stage::Connecting(None) => {}
            Stage::Connecting(Some(fault)) | Stage::Lost(fault) => {
                let reason = format!("{fault}. It is tried again");
                actions.push(Action::Tell(News::Problem { reason }));
            }
        }
    }
}

impl Adapter for Device {
    fn outbound(
        &mut self,
        packet: &[u8],
        _: IpAddr,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        let mut output = Vec::new();
        if let Some(client) = &mut self.client {
            client.send(packet, now, &mut output);
        }
        Self::pass(output, actions);
        true
    }

    fn inbound(&mut self, data: &[u8], from: SocketAddr, now: Instant, actions: &mut Vec<Action>) {
        let mut output = Vec::new();
        if let Some(client) = &mut self.client {
            client.receive(data, from, now, &mut output);
        }
        Self::pass(output, actions);
        self.tell(now, actions);
    }

    fn tick(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let waits = self.pause.is_some_and(|pause| now < pause);
        if self.client.is_none() && self.asked.is_none() && !self.ended && !waits {
            self.pause = None;
            self.begin(now, actions);
        }
        let mut output = Vec::new();
        if let Some(client) = &mut self.client {
            client.tick(now, &mut output);
        }
        Self::pass(output, actions);
        self.tell(now, actions);
    }

    fn renew(&mut self) {
        if let Some(client) = &mut self.client {
            client.renew();
        }
    }

    fn overhead(&self) -> u16 {
        Client::overhead(self.settings.old_ciphers)
    }

    fn step(&self) -> u16 {
        1
    }

    fn health(&self, now: Instant) -> Health {
        let client = self.client.as_ref();
        let state = match client.map(Client::state) {
            _ if self.ended => State::Ended,
            _ if self.asked.is_some() => State::Asks,
            Some(Stage::Up(_)) => State::Up,
            Some(Stage::Lost(_) | Stage::Connecting(Some(_))) => State::Lost,
            None if self.pause.is_some() => State::Lost,
            _ => State::Connecting,
        };
        Health {
            state,
            agreed: client
                .and_then(Client::agreed)
                .map(|agreed| now.duration_since(agreed)),
        }
    }

    fn weak(&self) -> bool {
        self.client.as_ref().is_some_and(Client::weak)
    }

    fn servers(&self) -> Vec<SocketAddr> {
        [START, SHARED]
            .map(|port| SocketAddr::new(self.server, port))
            .to_vec()
    }

    fn answer(&mut self, answer: Answer, now: Instant, actions: &mut Vec<Action>) {
        if let (Some(purpose), Answer::Text { text, .. }) = (self.asked, answer) {
            self.asked = None;
            self.proven &= purpose != Purpose::Password;
            self.refused = 0;
            self.texts.insert(purpose, text);
            self.begin(now, actions);
        }
    }

    fn close(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let mut output = Vec::new();
        if let Some(client) = &mut self.client {
            client.close(now, &mut output);
        }
        Self::pass(output, actions);
    }

    fn leave(&mut self, now: Instant, actions: &mut Vec<Action>) -> bool {
        let mut output = Vec::new();
        let done = match &mut self.client {
            Some(client) => client.leave(now, &mut output),
            None => true,
        };
        Self::pass(output, actions);
        done
    }
}
