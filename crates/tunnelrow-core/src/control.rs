//! What the command line and the window say to the service, and what it answers. One line of JSON each.

use crate::kind::{self, Purpose, Question};
use crate::plan::{Reason, Way};
use crate::profile::{Profile, Secrets};
use crate::settings::{Guard, Settings};
use crate::text::Name;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Room for the largest profile and the longest list of rules.
pub const LONGEST_LINE: u64 = 8 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Status {},
    Add {
        profile: Box<Profile>,
        secrets: Secrets,
        replace: bool,
    },
    /// What somebody said about a VPN that no file describes, to change it.
    Form {
        name: Name,
    },
    /// Puts another description in the place of one. What is kept for its server stays when that is still the same.
    Change {
        profile: Box<Profile>,
    },
    Remove {
        name: Name,
    },
    /// Switches VPNs and chains on, all or none.
    On {
        names: Vec<Name>,
    },
    Off {
        names: Vec<Name>,
    },
    AllOff {},
    Settings {},
    /// `version` is that of the settings that this change was made from.
    Arrange {
        settings: Settings,
        version: u64,
    },
    Which {
        address: IpAddr,
    },
    /// Asks a server on the internet from which address a VPN lets traffic out.
    Exit {
        name: Name,
    },
    /// Answers what a VPN asks. `number` is that of the question, so that an answer never goes to the next one.
    Answer {
        name: Name,
        number: u64,
        answer: kind::Answer,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    Done {},
    Refused {
        reason: String,
    },
    Status(Box<Status>),
    Settings {
        settings: Settings,
        version: u64,
    },
    Which(Answer),
    Exit {
        address: IpAddr,
    },
    /// Never with a secret, only which ones are kept.
    Form {
        profile: Box<Profile>,
        kept: Vec<Purpose>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Condition {
    Off,
    /// Switched on, and this machine has no network.
    Waiting,
    /// The address of its server is being looked up.
    LookingUp,
    Connecting,
    On,
    /// It does not answer any more.
    Lost,
    /// It waits for an answer of the user.
    Asks,
    /// It stopped, and only the user starts it again.
    Ended,
}

/// A question, and which VPN asks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asked {
    pub name: Name,
    pub number: u64,
    pub question: Question,
}

/// One VPN of a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    pub name: Name,
    pub condition: Condition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Warning {
    /// It uses ciphers that can be broken.
    Weak,
    /// Its server did not prove that it knows the password.
    Unproven,
    /// Another program on this machine speaks `IPsec` as well.
    Beside,
    /// The same, and this one is connected through the only port that both would use.
    SamePort,
    /// One of a newer service. It must not make the rest of the state unreadable.
    #[serde(untagged)]
    Other(String),
}

/// One VPN or one chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub name: Name,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<Name>,
    /// The VPNs of a chain, from here outwards. Empty for a VPN.
    pub hops: Vec<Hop>,
    pub kind: String,
    pub servers: Vec<String>,
    /// What it carries by itself, and how many networks that are in all. The last VPN of a chain counts.
    pub networks: Vec<IpNet>,
    pub networks_in_all: usize,
    pub dns: Vec<IpAddr>,
    /// What happens to its traffic without it, when no rule says otherwise.
    pub guard: Guard,
    pub condition: Condition,
    /// Seconds since it connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Seconds since the keys were last agreed on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agreed: Option<u64>,
    pub received: u64,
    pub sent: u64,
    /// It is on and did not say yet what it carries, so nothing is held back for it.
    #[serde(default)]
    pub open: bool,
    /// What it, or a VPN of the chain, wants to know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<Asked>,
    /// How its server called itself when it proved who it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proved: Option<String>,
    /// What is not as safe as it could be while it is connected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
    /// It names DNS servers, and questions go elsewhere.
    #[serde(default)]
    pub unasked: bool,
    /// Why it does not work, when that is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one thing to say, and they do not exclude each other"
)]
pub struct Status {
    pub version: String,
    pub lines: Vec<Line>,
    /// The interface with the way to the internet.
    pub network: Option<String>,
    /// The firewall holds what belongs in a VPN.
    pub guarded: bool,
    /// Questions for the DNS go around the VPN that takes everything, because it names no server for them.
    pub dns_outside: bool,
    /// Another program took the guard away since it was switched on. It is back.
    #[serde(default)]
    pub disturbed: bool,
    /// How many seconds ago that was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disturbed_ago: Option<u64>,
    /// The files of the service cannot be read. Everything stays stopped until somebody begins empty.
    #[serde(default)]
    pub closed: bool,
    /// The system could not be arranged as asked.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub address: IpAddr,
    pub network: IpNet,
    pub way: Way,
    pub reason: Reason,
    pub guarded: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_warning_of_a_newer_service_is_kept_as_it_says_it() {
        let text = r#"["weak","same-port","a later one"]"#;
        let read: Vec<Warning> = serde_json::from_str(text).unwrap();
        let later = Warning::Other("a later one".to_owned());
        assert_eq!(read, [Warning::Weak, Warning::SamePort, later]);
        assert_eq!(serde_json::to_string(&read).unwrap(), text);
    }
}
