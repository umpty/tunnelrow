#![forbid(unsafe_code)]
//! L2TP over `IPsec`, RFC 3193, as the client: `IPsec` around L2TP around PPP. Nothing here touches a socket or the clock.

mod client;
mod password;
mod ppp;
mod tunnel;

pub use client::{Client, Config, Given, Output, Proof, State};
#[doc(hidden)]
pub use password::for_a_test;
pub use tunnelrow_ipsec::suite::Secret;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error(transparent)]
    Ipsec(#[from] tunnelrow_ipsec::Fault),
    #[error("the server does not answer inside IPsec. It may still hold the last connection")]
    Silent,
    #[error("the server wants a password for the tunnel itself, which is not supported")]
    TunnelPassword,
    #[error("the server refused the connection with code {0}")]
    Refused(u16),
    #[error("the server does not accept the user name or the password")]
    Password,
    #[error("the password has expired")]
    Expired,
    #[error("this user may not connect now")]
    Forbidden,
    #[error("the server does not know the password either, so it is not the right one")]
    Impostor,
    #[error("the server wants to check the password in a way that is not supported")]
    Method,
    #[error(
        "the server proved before that it knows the password, and does not do that any more. If that is right, switch it off and add it again with --replace --plain-password"
    )]
    Unproven,
    #[error(
        "the server does not prove that it knows the password, so everybody who has the shared secret can ask for it. To allow that, switch it off and add it again with --replace --plain-password"
    )]
    Plain,
    #[error("the server starts over again and again")]
    Restless,
    #[error("the server gives no address")]
    Address,
    #[error("the server ended the connection")]
    Ended,
}

impl Fault {
    /// True when trying again changes nothing, whatever was before. Too many wrong passwords lock an account.
    pub fn lasts(&self) -> bool {
        matches!(
            self,
            Self::TunnelPassword
                | Self::Password
                | Self::Expired
                | Self::Forbidden
                | Self::Impostor
                | Self::Method
        )
    }
}
