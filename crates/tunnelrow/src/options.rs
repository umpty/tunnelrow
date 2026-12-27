//! The words of the command line.

use clap::{Parser, Subcommand};
use tunnelrow_core::text::Name;

/// One manager for every VPN
#[derive(Debug, Parser)]
#[command(
    version,
    disable_help_subcommand = true,
    after_help = "Example:\n  tunnelrow import ~/Downloads/nl-1.conf\n  tunnelrow on nl-1\n\nExit codes:\n  0  done\n  1  not done\n  2  wrong usage\n  3  switched on, and not connected yet"
)]
pub(crate) struct Options {
    /// Write one JSON document
    #[arg(long, global = true)]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Add VPNs from .conf files, a folder or zip of them, or - for standard input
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
    /// Remove a VPN and its keys
    Remove { name: Name },
    /// Switch VPNs on, next to those that are on
    On {
        #[arg(required = true)]
        names: Vec<Name>,
        /// Do not wait until they are connected
        #[arg(long)]
        no_wait: bool,
    },
    /// Switch VPNs off
    Off {
        #[arg(required_unless_present = "all")]
        names: Vec<Name>,
        /// Everything
        #[arg(long, conflicts_with = "names")]
        all: bool,
    },
    /// Show every VPN and what it does
    Status,
    /// Ask a public DNS server from which address a VPN lets traffic out
    Exit { name: Name },
    /// The part that runs as root
    Service {
        #[command(subcommand)]
        order: ServiceOrder,
    },
    /// Write completions for a shell
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Clone, Copy, Subcommand)]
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
    /// Run it here. The system does this
    Run {
        #[arg(long)]
        owner: u32,
    },
}
