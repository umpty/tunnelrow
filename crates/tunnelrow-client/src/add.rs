//! VPNs that no file describes, from what somebody says about them.

use anyhow::{Context, anyhow};
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use tunnelrow_core::control::Request;
use tunnelrow_core::l2tp::L2tp;
use tunnelrow_core::profile::{Endpoint, Kind, Offer, Profile, Secrets};
use tunnelrow_core::text::{Domain, Name};

/// The kinds that this program can add, for the window.
pub const KINDS: &[&str] = &["l2tp"];

/// L2TP over `IPsec`. It asks for the shared secret and the password once it is switched on.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Office {
    pub server: String,
    pub user: String,
    pub networks: Vec<IpNet>,
    pub domains: Vec<Domain>,
    pub local_name: Option<String>,
    pub old_ciphers: bool,
    pub plain_password: bool,
}

impl Office {
    pub fn named(self, name: Name, group: Option<Name>, replace: bool) -> anyhow::Result<Request> {
        let server = match self.server.trim().parse::<IpAddr>() {
            Ok(address) => SocketAddr::new(address, 500).to_string(),
            Err(_) => format!("{}:500", self.server.trim()),
        };
        let server = Endpoint::try_from(server)
            .map_err(|_| anyhow!("the server is a name or an address, without a port"))?;
        let kind = Kind::L2tp(L2tp {
            server,
            user: self.user,
            local_name: self.local_name,
            old_ciphers: self.old_ciphers,
            plain_password: self.plain_password,
        });
        let offer = Offer {
            networks: self.networks,
            domains: self.domains,
            ..Offer::default()
        };
        Ok(Request::Add {
            profile: Box::new(Profile::new(name, group, offer, kind)?),
            secrets: Secrets::Texts(BTreeMap::new()),
            replace,
        })
    }
}

/// What the form of the window says.
pub fn from_form(form: &serde_json::Value) -> anyhow::Result<Request> {
    let name = form["name"].as_str().unwrap_or_default().trim();
    let name: Name = name.parse().context("this cannot be a name")?;
    let says = form["says"].clone();
    match form["kind"].as_str() {
        Some("l2tp") => serde_json::from_value::<Office>(says)?.named(name, None, false),
        _ => Err(anyhow!("this program does not know that kind of VPN")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_form_makes_a_vpn_that_is_as_strict_as_it_can() {
        let form = json!({ "kind": "l2tp", "name": " office ", "says": {
            "server": "vpn.example.com ", "user": "eva", "networks": ["10.20.0.0/16"], "domains": ["office.example"] } });
        let Request::Add {
            profile, replace, ..
        } = from_form(&form).unwrap()
        else {
            panic!("another request")
        };
        assert_eq!((profile.name.as_str(), replace), ("office", false));
        let Kind::L2tp(kind) = &profile.kind else {
            panic!("another kind")
        };
        assert_eq!(kind.server.to_string(), "vpn.example.com:500");
        assert!(!kind.old_ciphers && !kind.plain_password);
        for (field, value) in [
            ("server", json!("vpn.example.com:99")),
            ("server", json!("")),
            ("user", json!("")),
            ("networks", json!([])),
            ("networks", json!(["10.0.0.1/99"])),
            ("domains", json!(["-"])),
            ("password", json!("x")),
        ] {
            let mut bad = form.clone();
            bad["says"][field] = value;
            assert!(from_form(&bad).is_err(), "{field}");
        }
        for (field, value) in [("kind", "x"), ("name", "-x"), ("name", "")] {
            let mut bad = form.clone();
            bad[field] = json!(value);
            assert!(from_form(&bad).is_err(), "{field}");
        }
    }
}
