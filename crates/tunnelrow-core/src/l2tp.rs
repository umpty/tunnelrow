//! L2TP over `IPsec` as an adapter. The protocol itself is in the crates `tunnelrow-l2tp` and `tunnelrow-ipsec`.

use crate::adapter::{Action, Adapter, Health, State};
use crate::kind::{Answer, Known, News, Purpose, Question};
use crate::profile::{BadProfile, Endpoint, Offer, SecretText};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use tunnelrow_ipsec::Fault as Ipsec;
use tunnelrow_ipsec::{SHARED, START};
use tunnelrow_l2tp::{Client, Config, Fault, Output, Proof, Secret, State as Stage};

const LONGEST: usize = 255;
/// A server that allows one connection for each user refuses the right password while it still holds the last one. It
/// is never sent again without the user, because an account can be locked by that.
const MAY_BE_BUSY: &str = "the server refuses the password that worked before. It may still hold the last connection. Switch it off, and on again after a minute, or give another password";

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
    /// Allows a server that takes the password without proving that it knows it.
    #[serde(default)]
    pub plain_password: bool,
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
    /// It says goodbye, which is no news for anybody.
    leaving: bool,
    /// The texts that worked before. A server that refuses one of them may mean something else.
    proven: BTreeSet<Purpose>,
    known: Known,
    /// No other program on this machine speaks `IPsec`.
    alone: bool,
    /// How the server called itself, as it was told.
    named: Option<String>,
    /// The last thing told, when that was an offer.
    offered: Option<Offer>,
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
        known: Known,
    ) -> Self {
        let headers = if server.is_ipv6() { 48 } else { 28 };
        let added = headers + Client::overhead(settings.old_ciphers);
        Self {
            proven: texts.keys().copied().collect(),
            settings,
            known,
            alone: true,
            promised,
            texts,
            server,
            local,
            mtu: outer.saturating_sub(added).max(576),
            client: None,
            told: None,
            asked: None,
            ended: false,
            leaving: false,
            offered: None,
            named: None,
        }
    }

    /// Another program on this machine speaks `IPsec`.
    #[must_use]
    pub fn beside(mut self) -> Self {
        self.alone = false;
        self
    }

    fn ask(&mut self, purpose: Purpose, reason: Option<String>, actions: &mut Vec<Action>) {
        self.client = None;
        self.told = None;
        self.offered = None;
        self.texts.remove(&purpose);
        self.wonder(purpose, reason, actions);
    }

    /// Asks without giving up what is there.
    fn wonder(&mut self, purpose: Purpose, reason: Option<String>, actions: &mut Vec<Action>) {
        self.asked = Some(purpose);
        let user = (purpose == Purpose::Password).then(|| self.settings.user.clone());
        actions.push(Action::Tell(News::Ask(Question::Text {
            purpose,
            user,
            reason,
        })));
    }

    /// Connects as soon as everything is known that it takes.
    fn begin(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let secret = |purpose| {
            let text = self.texts.get(&purpose)?;
            Some(Secret::new(text.text().as_bytes().to_vec()))
        };
        // One that was refused is not sent again without the user, also not in another network or after a restart.
        let refused = |purpose| {
            self.known.refused.contains(&purpose).then(|| {
                if self.texts.contains_key(&purpose) {
                    MAY_BE_BUSY.to_owned()
                } else {
                    Fault::Password.to_string()
                }
            })
        };
        let reason = refused(Purpose::Password);
        let (shared, password) = match (secret(Purpose::SharedSecret), secret(Purpose::Password)) {
            (None, _) => return self.ask(Purpose::SharedSecret, None, actions),
            (_, None) => return self.ask(Purpose::Password, reason, actions),
            _ if reason.is_some() => return self.ask(Purpose::Password, reason, actions),
            (Some(shared), Some(password)) => (shared, password),
        };
        let config = Config {
            server: self.server,
            local: self.local,
            secret: shared,
            name: self.settings.local_name.clone(),
            user: self.settings.user.clone(),
            password,
            weak: self.settings.old_ciphers,
            alone: self.alone,
            proven: self.proven.len() == 2,
            proof: match (self.known.mutual, self.settings.plain_password) {
                (true, _) => Proof::Again,
                (false, true) => Proof::Any,
                (false, false) => Proof::Once,
            },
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
    fn tell(&mut self, actions: &mut Vec<Action>) {
        let Some(state) = self.client.as_ref().map(Client::state) else {
            return;
        };
        // First of all, because the service has to know it whatever comes next.
        if !self.known.mutual && self.client.as_ref().is_some_and(Client::mutual) {
            self.known.mutual = true;
            actions.push(Action::Tell(News::Mutual));
        }
        if self.leaving {
            return;
        }
        let doubts = self.client.as_ref().is_some_and(Client::doubts_secret);
        if self.told.as_ref() == Some(state) {
            // It goes on with the secret that it has, so whoever only made the server silent for a while ends nothing.
            if doubts && self.asked.is_none() {
                let reason = Some(Ipsec::Secret.to_string());
                self.wonder(Purpose::SharedSecret, reason, actions);
            }
            return;
        }
        let state = state.clone();
        self.told = Some(state.clone());
        if !matches!(state, Stage::Up(_) | Stage::Connecting(None)) {
            self.offered = None;
        }
        match state {
            Stage::Up(given) => {
                self.proven = [Purpose::Password, Purpose::SharedSecret].into();
                self.asked = None;
                self.known.refused.clear();
                if self.named.as_ref() != Some(&given.server) {
                    self.named = Some(given.server.clone());
                    let name = given.server;
                    actions.push(Action::Tell(News::Server { name }));
                }
                let offer = Offer {
                    addresses: vec![given.address.into()],
                    dns: given.dns.into_iter().map(IpAddr::from).collect(),
                    mtu: Some(given.mtu),
                    ..self.promised.clone()
                };
                // A server can start over as often as it likes, and that is only news when something changed.
                if self.offered.as_ref() != Some(&offer) {
                    self.offered = Some(offer.clone());
                    actions.push(Action::Tell(News::Offer(offer)));
                }
            }
            // Whoever has another secret does not say so, but falls silent. The one that was kept may well be right.
            Stage::Refused(Fault::Ipsec(Ipsec::Secret)) => {
                let reason = Some(Ipsec::Secret.to_string());
                self.ask(Purpose::SharedSecret, reason, actions);
            }
            // What was kept stays kept, because it may well be right.
            Stage::Refused(Fault::Password) if self.proven.contains(&Purpose::Password) => {
                actions.push(Action::Tell(News::Doubted(Purpose::Password)));
                self.ask(Purpose::Password, Some(MAY_BE_BUSY.to_owned()), actions);
            }
            Stage::Refused(Fault::Password) => {
                actions.push(Action::Tell(News::Refused(Purpose::Password)));
                let reason = Some(Fault::Password.to_string());
                self.ask(Purpose::Password, reason, actions);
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
                let reason = Some(format!("{fault}. It is tried again"));
                actions.push(Action::Tell(News::Lost { reason }));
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
        self.tell(actions);
    }

    fn tick(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if self.client.is_none() && self.asked.is_none() && !self.ended {
            self.begin(now, actions);
        }
        let mut output = Vec::new();
        if let Some(client) = &mut self.client {
            client.tick(now, &mut output);
        }
        Self::pass(output, actions);
        self.tell(actions);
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

    fn unproven(&self) -> bool {
        let state = self.client.as_ref().map(Client::state);
        matches!(state, Some(Stage::Up(given)) if !given.mutual)
    }

    fn is_usual(&self) -> bool {
        self.client.as_ref().is_some_and(Client::is_usual)
    }

    fn set_alone(&mut self, alone: bool) {
        self.alone = alone;
        if let Some(client) = &mut self.client {
            client.set_alone(alone);
        }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        [START, SHARED]
            .map(|port| SocketAddr::new(self.server, port))
            .to_vec()
    }

    fn answer(&mut self, answer: Answer, now: Instant, actions: &mut Vec<Action>) {
        if let (Some(purpose), Answer::Text { text, .. }) = (self.asked, answer) {
            self.asked = None;
            self.proven.remove(&purpose);
            self.known.refused.remove(&purpose);
            self.texts.insert(purpose, text);
            self.begin(now, actions);
        }
    }

    fn close(&mut self, now: Instant, actions: &mut Vec<Action>) {
        self.leaving = true;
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
