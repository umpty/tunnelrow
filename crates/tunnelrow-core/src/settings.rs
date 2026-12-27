//! What the user decided: rules, chains and what happens when a VPN is gone.

use crate::text::Name;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MOST_RULES: usize = 1000;
pub const MOST_HOPS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    Through(Name),
    Direct,
    Block,
}

/// When traffic for a VPN is stopped instead of sent directly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Guard {
    /// While the VPN is switched on, also when it drops.
    #[default]
    WhileOn,
    /// Also while it is switched off.
    Always,
    /// Never: it goes directly when the VPN drops.
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Networks(Vec<IpNet>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub what: What,
    pub to: Target,
    /// `None`: as the VPN itself has it.
    #[serde(default)]
    pub guard: Option<Guard>,
}

/// What happens to traffic that no rule is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otherwise {
    /// `None`: each VPN carries the networks that it names itself.
    #[serde(default)]
    pub target: Option<Target>,
    #[serde(default)]
    pub guard: Option<Guard>,
}

/// VPNs one through another. The first one talks to its server directly, the last one lets the traffic out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub name: Name,
    pub hops: Vec<Name>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub otherwise: Otherwise,
    #[serde(default)]
    pub chains: Vec<Chain>,
    /// VPNs and chains for which it is not the usual choice.
    #[serde(default)]
    pub guards: BTreeMap<Name, Guard>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadSettings {
    #[error("there are more than {MOST_RULES} rules")]
    ManyRules,
    #[error("rule {0} names no network")]
    EmptyRule(usize),
    #[error("there is no VPN or chain called {0}")]
    Unknown(Name),
    #[error("there is already something called {0}")]
    SameName(Name),
    #[error("a chain has 2 to {MOST_HOPS} VPNs, each of them once")]
    Hops,
}

impl Settings {
    /// What counts for a VPN when a rule says nothing about it.
    pub fn guard(&self, name: &Name) -> Guard {
        self.guards.get(name).copied().unwrap_or_default()
    }

    /// Forgets what is said about VPNs and chains that are gone.
    pub fn tidy(&mut self, vpns: &[&Name]) {
        let chains: Vec<Name> = self.chains.iter().map(|chain| chain.name.clone()).collect();
        self.guards.retain(|name, guard| {
            *guard != Guard::default() && (vpns.contains(&name) || chains.contains(name))
        });
    }

    /// Checks that everything named exists. `vpns` are the names of the VPNs that are there.
    pub fn check(&self, vpns: &[&Name]) -> Result<(), BadSettings> {
        if self.rules.len() > MOST_RULES || self.chains.len() > MOST_RULES {
            return Err(BadSettings::ManyRules);
        }
        for (at, chain) in self.chains.iter().enumerate() {
            let taken = vpns
                .iter()
                .copied()
                .chain(self.chains[..at].iter().map(|other| &other.name));
            if taken.into_iter().any(|name| name.same(&chain.name)) {
                return Err(BadSettings::SameName(chain.name.clone()));
            }
            let twice = chain
                .hops
                .iter()
                .enumerate()
                .any(|(at, hop)| chain.hops[..at].contains(hop));
            if twice || !(2..=MOST_HOPS).contains(&chain.hops.len()) {
                return Err(BadSettings::Hops);
            }
            if let Some(hop) = chain.hops.iter().find(|hop| !vpns.contains(hop)) {
                return Err(BadSettings::Unknown(hop.clone()));
            }
        }
        for (at, rule) in self.rules.iter().enumerate() {
            let What::Networks(networks) = &rule.what;
            if networks.is_empty() || networks.len() > crate::profile::MOST_NETWORKS {
                return Err(BadSettings::EmptyRule(at + 1));
            }
        }
        let targets = self
            .rules
            .iter()
            .map(|rule| &rule.to)
            .chain(&self.otherwise.target);
        for target in targets {
            if let Target::Through(name) = target
                && !vpns.contains(&name)
                && !self.chains.iter().any(|chain| chain.name == *name)
            {
                return Err(BadSettings::Unknown(name.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_named_has_to_exist() {
        let [a, b, c]: [Name; 3] = ["a", "b", "chain"].map(|text| text.parse().unwrap());
        let vpns = [&a, &b];
        let chain = |name: &Name, hops: &[&Name]| Chain {
            name: name.clone(),
            hops: hops.iter().copied().cloned().collect(),
        };
        let with = |chains| Settings {
            chains,
            ..Settings::default()
        };
        assert_eq!(with(vec![chain(&c, &[&a, &b])]).check(&vpns), Ok(()));
        assert_eq!(
            with(vec![chain(&c, &[&a])]).check(&vpns),
            Err(BadSettings::Hops)
        );
        assert_eq!(
            with(vec![chain(&c, &[&a, &a])]).check(&vpns),
            Err(BadSettings::Hops)
        );
        assert_eq!(
            with(vec![chain(&c, &[&a, &c])]).check(&vpns),
            Err(BadSettings::Unknown(c.clone()))
        );
        assert_eq!(
            with(vec![chain(&a, &[&a, &b])]).check(&vpns),
            Err(BadSettings::SameName(a.clone()))
        );
        let rest = |name: &Name| Otherwise {
            target: Some(Target::Through(name.clone())),
            guard: None,
        };
        assert_eq!(
            Settings {
                otherwise: rest(&c),
                ..with(vec![chain(&c, &[&a, &b])])
            }
            .check(&vpns),
            Ok(())
        );
        assert_eq!(
            Settings {
                otherwise: rest(&c),
                ..Settings::default()
            }
            .check(&vpns),
            Err(BadSettings::Unknown(c))
        );
        let empty = Rule {
            what: What::Networks(Vec::new()),
            to: Target::Block,
            guard: None,
        };
        assert_eq!(
            Settings {
                rules: vec![empty],
                ..Settings::default()
            }
            .check(&vpns),
            Err(BadSettings::EmptyRule(1))
        );
    }
}
