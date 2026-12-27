//! `OpenVPN`, from the side of the client. The protocol is written here and the cryptography is that of `rustls` and
//! `ring`. Everything but `tcp` works on bytes and on a time that is given,
//! without sockets, files or threads.

mod channel;
mod data;
pub mod import;
mod keys;
mod push;
mod session;
mod tcp;
mod trust;
mod wrap;

pub use session::{Session, Start};
pub use tcp::Tcp;
