//! What is asked of the system: an interface, routes, a firewall, the DNS, and putting all of it back.

pub mod arrange;
#[cfg(unix)]
pub mod cage;
pub mod command;
#[cfg(unix)]
pub mod device;
pub mod firewall;
#[cfg(unix)]
pub mod handed;
pub mod journal;
pub mod link;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
pub mod platform;
#[cfg(target_os = "macos")]
mod routes;
#[cfg(unix)]
pub mod socket;
