//! VPNs that no file describes, from what somebody says about them.

use anyhow::{Context, anyhow, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use tunnelrow_core::control::Request;
use tunnelrow_core::kind::Purpose;
use tunnelrow_core::l2tp::L2tp;
use tunnelrow_core::profile::{Endpoint, FortiGate, Kind, Offer, Profile, SecretText, Secrets};
use tunnelrow_core::text::{Domain, Name};

/// The kinds that this program can add, for the window.
pub const KINDS: &[&str] = &["l2tp", "fortigate"];
/// Those of them that can be changed later.
pub const CHANGES: &[&str] = &["l2tp"];

const HTTPS: u16 = 443;

/// L2TP over `IPsec`. It asks for the shared secret and the password once it is switched on.
#[derive(Debug, Default, Serialize, Deserialize)]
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

/// A server as people write it: a name or an address, with or without a port, also copied from a browser.
fn server(text: &str) -> anyhow::Result<Endpoint> {
    let plain = text.strip_prefix("https://").unwrap_or(text);
    let plain = plain.strip_suffix('/').unwrap_or(plain);
    if plain.contains('/') {
        bail!("a server is a name or an address. What comes after the / is the realm");
    }
    if let Ok(endpoint) = Endpoint::try_from(plain.to_owned()) {
        return Ok(endpoint);
    }
    let whole = if plain.contains(':') && !plain.starts_with('[') {
        format!("[{plain}]:{HTTPS}")
    } else {
        format!("{plain}:{HTTPS}")
    };
    Ok(whole.try_into()?)
}

/// The SSL VPN of a `FortiGate`. It asks for the password once it is switched on.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gate {
    pub server: String,
    pub user: String,
    pub realm: Option<String>,
    pub browser: bool,
    pub domains: Vec<Domain>,
}

impl Gate {
    /// The certificate of this client comes with its key in `texts`.
    pub fn named(
        self,
        name: Name,
        group: Option<Name>,
        replace: bool,
        certificate: Option<String>,
        texts: BTreeMap<Purpose, SecretText>,
    ) -> anyhow::Result<Request> {
        let kind = Kind::FortiGate(FortiGate {
            server: server(self.server.trim())?,
            user: self.user,
            realm: self.realm,
            browser: self.browser,
            domains: self.domains,
            certificate,
        });
        Ok(Request::Add {
            profile: Box::new(Profile::new(name, group, Offer::default(), kind)?),
            secrets: Secrets::Texts(texts),
            replace,
        })
    }
}

/// What the form of the window says. `change` puts it in the place of what is there.
pub fn from_form(form: &serde_json::Value, change: bool) -> anyhow::Result<Request> {
    let name = form["name"].as_str().unwrap_or_default().trim();
    let name: Name = name.parse().context("this cannot be a name")?;
    let says = form["says"].clone();
    let group = form["group"].as_str().map(str::parse).transpose()?;
    let request = match form["kind"].as_str() {
        Some("l2tp") => serde_json::from_value::<Office>(says)?.named(name, group, false)?,
        Some("fortigate") => {
            let gate = serde_json::from_value::<Gate>(says)?;
            gate.named(name, group, false, None, BTreeMap::new())?
        }
        _ => return Err(anyhow!("this program does not know that kind of VPN")),
    };
    Ok(match request {
        Request::Add { profile, .. } if change => Request::Change { profile },
        other => other,
    })
}

/// The same form, filled in with what is there.
pub fn to_form(profile: &Profile) -> anyhow::Result<serde_json::Value> {
    let Kind::L2tp(l2tp) = &profile.kind else {
        return Err(anyhow!("{} came from a file", profile.name));
    };
    let server = match &l2tp.server {
        Endpoint::Address(address) => address.ip().to_string(),
        Endpoint::Name(name, _) => name.to_string(),
    };
    let says = Office {
        server,
        user: l2tp.user.clone(),
        networks: profile.offer.networks.clone(),
        domains: profile.offer.domains.clone(),
        local_name: l2tp.local_name.clone(),
        old_ciphers: l2tp.old_ciphers,
        plain_password: l2tp.plain_password,
    };
    Ok(
        serde_json::json!({ "kind": "l2tp", "name": profile.name, "group": profile.group, "says": says }),
    )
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
        } = from_form(&form, false).unwrap()
        else {
            panic!("another request")
        };
        assert_eq!((profile.name.as_str(), replace), ("office", false));
        let Kind::L2tp(kind) = &profile.kind else {
            panic!("another kind")
        };
        assert_eq!(kind.server.to_string(), "vpn.example.com:500");
        assert!(!kind.old_ciphers && !kind.plain_password);
        // What comes out of the form that is filled in is the same VPN.
        let filled = to_form(&profile).unwrap();
        assert_eq!(filled["says"]["server"], "vpn.example.com");
        let Request::Change { profile: again } = from_form(&filled, true).unwrap() else {
            panic!("another request")
        };
        assert_eq!(again, profile);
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
            assert!(from_form(&bad, false).is_err(), "{field}");
        }
        for (field, value) in [("kind", "x"), ("name", "-x"), ("name", "")] {
            let mut bad = form.clone();
            bad[field] = json!(value);
            assert!(from_form(&bad, false).is_err(), "{field}");
        }
    }

    #[test]
    fn the_form_of_a_fortigate_makes_one() {
        let form = json!({ "kind": "fortigate", "name": "branch", "says": {
            "server": "vpn.example.com", "user": "eva", "realm": null, "browser": false, "domains": ["office.example"] } });
        let Request::Add { profile, .. } = from_form(&form, false).unwrap() else {
            panic!("another request")
        };
        let Kind::FortiGate(kind) = &profile.kind else {
            panic!("another kind")
        };
        assert_eq!(kind.server.to_string(), "vpn.example.com:443");
        assert_eq!((kind.user.as_str(), kind.domains.len()), ("eva", 1));
        let mut browser = form.clone();
        browser["says"]["user"] = json!("");
        browser["says"]["browser"] = json!(true);
        from_form(&browser, false).unwrap();
        for (field, value) in [
            ("server", json!("")),
            ("server", json!("vpn.example.com/staff")),
            ("user", json!("")),
            ("browser", json!(true)),
            ("realm", json!("")),
            ("domains", json!(["-"])),
            ("password", json!("x")),
        ] {
            let mut bad = form.clone();
            bad["says"][field] = value;
            assert!(from_form(&bad, false).is_err(), "{field}");
        }
    }

    #[test]
    fn a_server_is_read_as_people_write_it() {
        for (text, wanted) in [
            ("vpn.example.com", "vpn.example.com:443"),
            ("vpn.example.com:10443", "vpn.example.com:10443"),
            ("https://vpn.example.com/", "vpn.example.com:443"),
            ("192.0.2.1", "192.0.2.1:443"),
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ] {
            assert_eq!(server(text).unwrap().to_string(), wanted);
        }
        for bad in [
            "",
            "vpn.example.com/staff",
            "a b",
            "vpn.example.com:0",
            "0.0.0.0",
        ] {
            assert!(server(bad).is_err(), "{bad}");
        }
    }
}
