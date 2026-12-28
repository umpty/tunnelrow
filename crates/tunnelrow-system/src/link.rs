//! The network that this machine is connected to.

use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    /// The interface with the way to the internet. `None` without a network.
    pub interface: Option<String>,
    /// The address of that interface. Another one ends every connection.
    pub address4: Option<IpAddr>,
    pub gateway4: Option<IpAddr>,
    pub gateway6: Option<IpAddr>,
    pub mtu: u16,
    /// Every network that an interface of this machine is in, except ours.
    pub networks: Vec<IpNet>,
    /// The DNS servers of that network, without ours.
    pub resolvers: Vec<IpAddr>,
    /// A route for everything leads into our own interface, which somebody else made. Nothing finds its way out then.
    pub astray: bool,
    /// Interfaces of other VPN programs.
    pub others: Vec<String>,
}

pub const USUAL_MTU: u16 = 1500;
