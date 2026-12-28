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
    /// It ended the call, or the whole tunnel.
    #[error("{}", hung_up(*call, *result, *error, text))]
    HungUp {
        call: bool,
        result: u16,
        error: u16,
        text: String,
    },
    /// It ended the connection inside, with a text or without.
    #[error("the server ended the connection (PPP){}", said(.0))]
    LinkEnded(String),
    #[error("the server and this side cannot agree on the connection (PPP)")]
    Disagreed,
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
    #[error(
        "the server only takes the port that another VPN on this machine may use. Stop that one first, and this one goes on by itself"
    )]
    Taken,
    /// Some servers have one word for both.
    #[error(
        "the server says that it takes none of the ciphers that are allowed for this VPN. If those are right, it only takes the port that another VPN on this machine may use"
    )]
    CiphersOrTaken,
    #[error("the server starts over again and again")]
    Restless,
    #[error("the server gives no address")]
    Address,
}

const LONGEST_TEXT: usize = 120;

/// A text of the server without what a terminal would obey.
fn clean(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut clean = String::new();
    let mut letters = text.chars().peekable();
    while let Some(letter) = letters.next() {
        if letter == '\u{1b}' || letter == '\u{9b}' {
            // The rest of an order for a terminal: up to its last letter.
            if letter == '\u{9b}' || letters.next_if_eq(&'[').is_some() {
                while letters.next_if(|next| (' '..='?').contains(next)).is_some() {}
                letters.next();
            }
        } else if letter.is_control()
            || matches!(letter, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffd}')
        {
            clean.push(' ');
        } else {
            clean.push(letter);
        }
    }
    let words: Vec<&str> = clean.split_whitespace().collect();
    words.join(" ").chars().take(LONGEST_TEXT).collect()
}

fn said(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        // One of its own would look like the end of what it says.
        format!(" and says \"{}\"", text.replace('"', "'"))
    }
}

/// In the words of RFC 2661, 4.4.2.
fn hung_up(call: bool, result: u16, error: u16, text: &str) -> String {
    let what = if call { "call" } else { "tunnel" };
    let why = match (call, result) {
        (_, 0) => "without a reason",
        (false, 1) => "without anything being wrong",
        (_, 2) => "because of an error",
        (false, 3) => "because there is one already",
        (false, 4) => "because this machine may not have one",
        (false, 5) => "because of the version of L2TP",
        (false, 6) => "because it shuts down",
        (true, 1) => "because the line was lost",
        (true, 3) => "for a reason of its administrator",
        (true, 4 | 5) => "because it has no room for it",
        (true, 10) => "because it took too long",
        _ => "for another reason",
    };
    let error = match error {
        0 => String::new(),
        error => format!(", error {error}"),
    };
    format!(
        "the server ended the {what} (L2TP, code {result}{error}) {why}{}",
        said(text)
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_names_the_layer_and_obeys_nobody() {
        let hung = |call, result, error, text: &[u8]| Fault::HungUp {
            call,
            result,
            error,
            text: clean(text),
        };
        for (fault, words) in [
            (
                hung(false, 6, 0, b""),
                "the server ended the tunnel (L2TP, code 6) because it shuts down",
            ),
            (
                hung(true, 2, 6, b"\x1b[31mno \x07more\x1b[0m\r\nroom\x9b2J"),
                "the server ended the call (L2TP, code 2, error 6) because of an error and says \"no more room 2J\"",
            ),
            (
                Fault::LinkEnded(clean("a\u{202e}b \u{9b}2Jc\u{1b}]0;x".as_bytes())),
                "the server ended the connection (PPP) and says \"a b c]0;x\"",
            ),
            (
                Fault::LinkEnded(clean(b"no\". Go to \"x")),
                "the server ended the connection (PPP) and says \"no'. Go to 'x\"",
            ),
            (
                Fault::LinkEnded(clean(&[0; 9])),
                "the server ended the connection (PPP)",
            ),
        ] {
            assert_eq!(fault.to_string(), words);
        }
        assert_eq!(clean(&[b'x'; 9000]).len(), LONGEST_TEXT);
    }
}
