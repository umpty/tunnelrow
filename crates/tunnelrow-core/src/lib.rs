#![forbid(unsafe_code)]
//! Everything that decides about traffic: imported files, rules, and the router that VPNs of every kind hang on.
//! Nothing here touches a file, a socket or the clock.

pub mod adapter;
pub mod apart;
pub mod control;
pub mod dns;
pub mod engine;
pub mod flows;
pub mod import;
pub mod kind;
pub mod l2tp;
pub mod packet;
pub mod pieces;
pub mod plan;
pub mod profile;
pub mod settings;
pub mod text;
pub mod wireguard;
