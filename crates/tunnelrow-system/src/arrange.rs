//! What the system has to look like.

use std::net::{IpAddr, SocketAddr};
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
    pub servers: Vec<SocketAddr>,
    pub mtu: u16,
    pub dns: Option<Dns>,
}

#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error(transparent)]
    Command(#[from] crate::command::CommandError),
    #[error("{0}: {1}")]
    File(&'static str, std::io::Error),
    #[error("{0}")]
    Unable(String),
}
