//! What every kind of VPN is to the router: something that takes packets and gives packets.

use crate::apart::{About, Order};
use crate::kind::{Answer, News};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// What an adapter wants to happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this to a server of the VPN, directly or through the VPN before it.
    Send { to: SocketAddr, data: Vec<u8> },
    /// A packet came out of the VPN.
    Receive(Vec<u8>),
    /// Give this packet to the driver of the VPN, see [`crate::kind`].
    Hand(Vec<u8>),
    /// Something that the service has to know, as a driver says it. For a kind that learns its addresses while
    /// connecting, asks for a password, or can end. The state itself is in [`Adapter::health`].
    Tell(News),
    /// Something for the process that this adapter runs in, see [`crate::apart`].
    Order(Order),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Connecting,
    Up,
    /// It worked, and does not answer any more.
    Lost,
    /// It waits for an answer of the user.
    Asks,
    /// It stopped, and only the user starts it again.
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub state: State,
    /// How long ago the keys were last agreed on.
    pub agreed: Option<Duration>,
}

pub trait Adapter: Send {
    /// Takes a packet for this VPN. False when no server of it carries this address.
    fn outbound(
        &mut self,
        packet: &[u8],
        destination: IpAddr,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool;
    /// Takes what came from the network. Everything that does not prove to be from the VPN is dropped.
    fn inbound(&mut self, data: &[u8], from: SocketAddr, now: Instant, actions: &mut Vec<Action>);
    /// Called a few times a second.
    fn tick(&mut self, now: Instant, actions: &mut Vec<Action>);
    /// Agrees on new keys at once: the machine slept, or has another network.
    fn renew(&mut self);
    /// The bytes that this kind adds to a packet, without the headers of IP and UDP.
    fn overhead(&self) -> u16;
    /// The largest packet that fits is a multiple of this.
    fn step(&self) -> u16;
    /// True when it is connected with ciphers that can be broken.
    fn weak(&self) -> bool {
        false
    }
    /// True when it is connected, and the server did not prove that it knows the password.
    fn unproven(&self) -> bool {
        false
    }
    /// True when it is connected through the one port that another program would use as well.
    fn is_usual(&self) -> bool {
        false
    }
    /// Whether nobody else on this machine uses that port.
    fn set_alone(&mut self, _: bool) {}
    fn health(&self, now: Instant) -> Health;
    /// The servers it sends datagrams to. Empty for a kind with a driver.
    fn servers(&self) -> Vec<SocketAddr>;
    /// Takes over what a driver says about itself. An adapter that knows its own state leaves this out.
    fn set_state(&mut self, _: State, _: Instant) {}
    /// Takes the answer to the last question.
    fn answer(&mut self, _: Answer, _: Instant, _: &mut Vec<Action>) {}
    /// The connection to the server is gone. Only for protocols over TCP.
    fn broken(&mut self, _: Instant, _: &mut Vec<Action>) {}
    /// Takes over how an adapter in another process is.
    fn learn(&mut self, _: About, _: Instant) {}
    /// Whether something may be sent to this address for the VPN.
    fn allows(&self, _: SocketAddr) -> bool {
        true
    }
    /// Says goodbye, for a server that would keep the session otherwise. Only [`Adapter::leave`] is
    /// called after this.
    fn close(&mut self, _: Instant, _: &mut Vec<Action>) {}
    /// Goes on with the goodbye after [`Adapter::close`], for a server that has to answer before the rest. True when
    /// nothing is left to say. Only called in a process of its own.
    fn leave(&mut self, _: Instant, _: &mut Vec<Action>) -> bool {
        true
    }
}
