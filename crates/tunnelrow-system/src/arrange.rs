//! What the system has to look like.

use std::net::IpAddr;
use tunnelrow_core::kind::Server;
use tunnelrow_core::plan::Table;
use tunnelrow_core::text::Domain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Questions {
    /// Every question for the DNS comes to us.
    All,
    /// Only those about these domains.
    Only(Vec<Domain>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns {
    pub servers: Vec<IpAddr>,
    pub questions: Questions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arrangement {
    pub table: Table,
    /// Servers that we talk to over the network ourselves.
    pub servers: Vec<Server>,
    /// Those of `servers` that a program without our rights talks to, over a socket that it handed to us.
    pub adopted: Vec<Server>,
    pub mtu: u16,
    pub dns: Option<Dns>,
}

/// What a look at the system shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    All,
    /// Nothing was taken away, but it has to be made again: the network named its own DNS servers, as every network does
    /// when it comes, or the owner changed what was in the way.
    Again,
    /// Another program took the rules away that lead traffic into a VPN. It is stopped meanwhile.
    Unled,
    /// Another program took the guard away, or made a way around it.
    Open,
}

#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error(transparent)]
    Command(#[from] crate::command::CommandError),
    #[error("{0}: {1}")]
    File(&'static str, std::io::Error),
    #[error("{0}")]
    Unable(String),
    #[error("still there: {}", .0.join("; "))]
    Left(Vec<String>),
}
