//! The words of the command line.

use clap::{Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::PathBuf;
use tunnelrow_core::text::{Domain, Name};

/// One manager for every VPN
#[derive(Debug, Parser)]
#[command(
    version,
    disable_help_subcommand = true,
    after_help = "Example:\n  tunnelrow import ~/Downloads/nl-1.conf\n  tunnelrow on nl-1\n  tunnelrow rule add 10.9.0.0/16 --to work\n\nExit codes:\n  0  done\n  1  not done\n  2  wrong usage\n  3  switched on, and not connected yet"
)]
pub(crate) struct Options {
    /// Write one JSON document
    #[arg(long, global = true)]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum GuardChoice {
    /// Stop the traffic while the VPN is on and does not work
    WhileOn,
    /// Stop it also while the VPN is off
    Always,
    /// Let it go directly
    Never,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Add VPNs from .conf and .ovpn files, a folder or zip of them, or - for standard input
    Import {
        #[arg(required = true)]
        files: Vec<String>,
        /// The name, instead of that of the file
        #[arg(long)]
        name: Option<Name>,
        /// The service that they belong to
        #[arg(long)]
        group: Option<Name>,
        /// Replace a VPN that has this name
        #[arg(long)]
        replace: bool,
    },
    /// Add a VPN by hand, for a kind that has no files
    Add {
        #[command(subcommand)]
        kind: AddKind,
    },
    /// Remove a VPN and its keys
    Remove { name: Name },
    /// Switch VPNs or chains on, next to those that are on
    On {
        #[arg(required = true)]
        names: Vec<Name>,
        /// Do not wait until they are connected
        #[arg(long)]
        no_wait: bool,
    },
    /// Answer what a VPN asks: a password, a code, or whether a certificate is right
    Answer {
        name: Name,
        /// Keep the password for the next time
        #[arg(long)]
        keep: bool,
    },
    /// Switch VPNs or chains off
    Off {
        #[arg(required_unless_present = "all")]
        names: Vec<Name>,
        /// Everything
        #[arg(long, conflicts_with = "names")]
        all: bool,
    },
    /// Show every VPN and what it does
    Status,
    /// Show where traffic to an address goes, and which rule says so
    Which { address: IpAddr },
    /// Ask a public DNS server from which address a VPN lets traffic out
    Exit { name: Name },
    /// Rules: the first one that fits counts
    Rule {
        #[command(subcommand)]
        order: RuleOrder,
    },
    /// Choose what happens to everything without a rule: own, direct, block, a VPN or a chain
    Rest {
        /// "own" gives each VPN the networks that it names itself
        to: String,
        /// What happens without its VPN, instead of what that VPN itself has
        #[arg(long, value_enum)]
        guard: Option<GuardChoice>,
    },
    /// Choose what happens to the traffic of a VPN when it drops
    Guard {
        name: Name,
        #[arg(value_enum)]
        choice: GuardChoice,
    },
    /// VPNs one through another
    Chain {
        #[command(subcommand)]
        order: ChainOrder,
    },
    /// The part that runs as root
    Service {
        #[command(subcommand)]
        order: ServiceOrder,
    },
    /// Write completions for a shell
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AddKind {
    #[command(about = "The SSL VPN of a FortiGate")]
    Fortigate {
        name: Name,
        /// Its name or address, with :port when that is not 443
        #[arg(long)]
        server: String,
        #[arg(long, required_unless_present = "browser")]
        user: Option<String>,
        #[arg(long)]
        realm: Option<String>,
        /// Sign in with the browser (SAML)
        #[arg(long, conflicts_with = "user")]
        browser: bool,
        /// A domain whose names are asked inside, for a server that does not say so
        #[arg(long, value_name = "DOMAIN")]
        domain: Vec<Domain>,
        /// The certificate of this client, a PEM file
        #[arg(long, requires = "key")]
        certificate: Option<PathBuf>,
        /// Its private key, a PEM file
        #[arg(long, requires = "certificate")]
        key: Option<PathBuf>,
        /// The service that it belongs to
        #[arg(long)]
        group: Option<Name>,
        /// Replace a VPN that has this name
        #[arg(long)]
        replace: bool,
    },
    #[command(about = "L2TP over IPsec with a shared secret, a user name and a password")]
    L2tp {
        name: Name,
        /// The name or the address of the server
        #[arg(long)]
        server: String,
        #[arg(long)]
        user: String,
        /// A network that is reached through it. 0.0.0.0/0 is everything
        #[arg(long = "network", required = true, value_parser = network)]
        networks: Vec<IpNet>,
        /// A domain that only the DNS server of this VPN knows
        #[arg(long = "domain")]
        domains: Vec<Domain>,
        /// How this machine calls itself, when the server asks for a name or a group
        #[arg(long)]
        local_name: Option<String>,
        /// Allow 3DES and keys of 1024 bits, for a server that knows nothing better
        #[arg(long)]
        old_ciphers: bool,
        /// Allow a server that takes the password without proving that it knows it. Everybody who has the shared
        /// secret can ask for the password then
        #[arg(long)]
        plain_password: bool,
        /// The service that it belongs to
        #[arg(long)]
        group: Option<Name>,
        /// Replace a VPN that has this name
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuleOrder {
    /// Show all rules in order
    List,
    /// Add a rule for addresses or networks
    Add {
        /// Such as 10.9.0.0/16 or 192.0.2.7
        #[arg(required = true, value_parser = network)]
        networks: Vec<IpNet>,
        /// direct, block, a VPN or a chain
        #[arg(long)]
        to: String,
        /// Its place in the list, from 1. Without this it is the last
        #[arg(long)]
        at: Option<usize>,
        /// What happens without its VPN, instead of what that VPN itself has
        #[arg(long, value_enum)]
        guard: Option<GuardChoice>,
    },
    /// Remove the rule at a place
    Remove { place: usize },
    /// Move a rule to another place
    Move { from: usize, to: usize },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ChainOrder {
    /// Show all chains
    List,
    /// Make a chain. Traffic goes through the VPNs in this order
    Add {
        name: Name,
        #[arg(required = true, num_args = 2..)]
        hops: Vec<Name>,
    },
    /// Remove a chain. Its VPNs stay
    Remove { name: Name },
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum ServiceOrder {
    /// Install and start the service, or replace it by this version
    Install {
        /// The user who may use it. Without this, whoever typed sudo
        #[arg(long)]
        owner: Option<u32>,
    },
    /// Stop and remove the service, and put the network back
    Uninstall {
        /// Remove the VPNs and their keys too
        #[arg(long)]
        forget: bool,
    },
    /// Put the network back after a crash, when the service does not run
    Repair,
    /// Speaks with the server of one VPN, without rights. The service does this
    #[command(hide = true)]
    Speak {
        #[arg(long)]
        user: u32,
    },
    /// Becomes another program in the cage of such a process. The service does this
    #[command(hide = true)]
    Enter {
        #[arg(long)]
        user: u32,
        program: PathBuf,
    },
    /// Ends what is left of such a process. The service does this
    #[command(hide = true)]
    End {
        #[arg(long)]
        user: u32,
    },
    /// Stop the service, switch every VPN off, and let all traffic go directly
    Open,
    /// Run it here. The system does this
    Run {
        #[arg(long)]
        owner: u32,
    },
}

fn network(text: &str) -> Result<IpNet, String> {
    let found = text
        .parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from));
    let network = found.map_err(|_| "not an address or a network".to_owned())?;
    if network.trunc() != network {
        return Err(format!("the network is {}", network.trunc()));
    }
    Ok(network)
}
