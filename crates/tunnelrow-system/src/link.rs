//! The network that this machine is connected to.

use ipnet::IpNet;
use std::net::IpAddr;
use tunnelrow_core::plan::{Entry, Table, Way};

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
    /// The system only takes a question of the router about our address for a real one when its own routes lead back to
    /// that router over the network card. So the router stays out of every VPN.
    pub strict: bool,
    /// Interfaces of other VPN programs.
    pub others: Vec<String>,
}

pub const USUAL_MTU: u16 = 1500;

impl Link {
    /// The router and the entry that it would belong to, when it has to stay out of a VPN.
    pub fn router_in<'a>(&self, table: &'a Table) -> Option<(IpAddr, &'a Entry)> {
        let router = self.gateway4.filter(|_| self.strict)?;
        let entry = table.find(router)?;
        (entry.way != Way::Direct).then_some((router, entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelrow_core::plan::closed;

    #[test]
    fn the_router_only_matters_with_a_strict_check_and_inside_a_vpn() {
        let table = closed(&["192.168.1.0/24".parse().unwrap()]);
        let link = |router: &str, strict| Link {
            gateway4: router.parse().ok(),
            strict,
            ..Link::default()
        };
        assert!(link("203.0.113.1", true).router_in(&table).is_some());
        assert!(link("203.0.113.1", false).router_in(&table).is_none());
        assert!(link("192.168.1.1", true).router_in(&table).is_none());
        assert!(link("", true).router_in(&table).is_none());
    }
}
