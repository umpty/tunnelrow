//! A small internet for tests: `WireGuard` servers, a DNS server and services that say who asked them.

#[cfg(target_os = "macos")]
pub mod card;
pub mod gate;
pub mod gateway;
#[cfg(unix)]
pub mod hostile;
pub mod made_up;
mod web;
pub mod world;
