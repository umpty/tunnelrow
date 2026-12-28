#![forbid(unsafe_code)]
//! `IPsec` between this program and one server, without the kernel: IKE agrees on keys, and ESP travels in datagrams of
//! UDP. Nothing here touches a socket or the clock. Whoever uses it brings what arrived, asks what to send, and says
//! what time it is.

pub mod esp;
pub mod ikev1;
mod primes;
pub mod suite;
pub mod wire;

use std::net::SocketAddr;

/// Where IKE starts, and where it goes on together with ESP once both sides know about NAT.
pub const START: u16 = 500;
pub const SHARED: u16 = 4500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// A datagram for the server.
    Send { to: SocketAddr, data: Vec<u8> },
    /// What was inside a packet, with the number of its protocol.
    Receive { protocol: u8, data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Connecting,
    Up,
    /// It is over. Somebody has to start again.
    Down(Fault),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error("the server does not answer")]
    Silent,
    #[error("the server does not answer any more")]
    Lost,
    #[error("the server says that it takes none of the ciphers that are allowed for this VPN")]
    Ciphers,
    #[error(
        "the server falls silent once the shared secret is used. Most likely it has another one, or knows this side by another name"
    )]
    Secret,
    #[error("the server says nothing about IPsec in UDP, and without that it does not work")]
    Udp,
    #[error("the server refused it with code {0}")]
    Refused(u16),
    #[error("the server took back the keys for the packets (IPsec, ESP)")]
    KeysDeleted,
    #[error("the server ended the agreement with this machine (IPsec, IKE)")]
    AgreementDeleted,
    #[error("it was switched off")]
    Closed,
}
