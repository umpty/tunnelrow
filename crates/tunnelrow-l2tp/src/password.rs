//! Proving a password: CHAP, RFC 1994, and version 2 of the one of Microsoft, RFC 2759.

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use md4::Md4;
use md5::Md5;
use sha1::{Digest, Sha1};
use std::fmt::Write;
use tunnelrow_ipsec::suite::{Secret, random, same};
use zeroize::Zeroizing;

pub(crate) fn chap(id: u8, password: &[u8], challenge: &[u8]) -> Vec<u8> {
    let mut hash = Md5::new();
    hash.update([id]);
    hash.update(password);
    hash.update(challenge);
    hash.finalize().to_vec()
}

/// An answer to a challenge, and what a server has to say that knows the password.
pub(crate) struct Answer {
    pub(crate) value: Vec<u8>,
    pub(crate) expected: String,
}

fn hash<D: Digest>(parts: &[&[u8]]) -> Secret {
    let mut hash = D::new();
    for part in parts {
        hash.update(part);
    }
    Zeroizing::new(hash.finalize().to_vec())
}

/// Seven bytes become eight, with room for a parity that nobody looks at.
fn spread(seven: &[u8]) -> [u8; 8] {
    let bits = seven
        .iter()
        .fold(0_u64, |bits, byte| bits << 8 | u64::from(*byte));
    std::array::from_fn(|at| u8::try_from((bits >> (49 - 7 * at)) & 0x7f).unwrap_or(0) << 1)
}

fn respond(challenge: &[u8], hash: &[u8]) -> Vec<u8> {
    let mut long = Zeroizing::new([0_u8; 21]);
    long[..16].copy_from_slice(&hash[..16]);
    let mut out = Vec::with_capacity(24);
    for seven in long.chunks(7) {
        let mut block = [0_u8; 8];
        block.copy_from_slice(&challenge[..8]);
        let mut block = block.into();
        Des::new(&spread(seven).into()).encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    out
}

const SIGN: &[u8] = b"Magic server to client signing constant";
const PAD: &[u8] = b"Pad to make it do more than one iteration";

fn answer(user: &str, password: &str, theirs: &[u8], ours: &[u8]) -> Answer {
    let wide: Secret = Zeroizing::new(password.encode_utf16().flat_map(u16::to_le_bytes).collect());
    // The name of a domain in front is not part of what is hashed.
    let bare = user.rsplit('\\').next().unwrap_or(user);
    let challenge = hash::<Sha1>(&[ours, theirs, bare.as_bytes()]);
    let once = hash::<Md4>(&[&wide]);
    let twice = hash::<Md4>(&[&once]);
    let response = respond(&challenge, &once);
    let sum = hash::<Sha1>(&[&twice, &response, SIGN]);
    let sum = hash::<Sha1>(&[&sum, &challenge[..8], PAD]);
    let expected = sum.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02X}");
        text
    });
    let mut value = ours.to_vec();
    value.extend([0; 8]);
    value.extend(response);
    value.push(0);
    Answer { value, expected }
}

/// What the answer to these two challenges is, and what the server says to that. For a server of the tests.
#[doc(hidden)]
pub fn for_a_test(user: &str, password: &str, theirs: &[u8], ours: &[u8]) -> (Vec<u8>, String) {
    let answer = answer(user, password, theirs, ours);
    (answer.value, answer.expected)
}

pub(crate) fn microsoft(user: &str, password: &str, challenge: &[u8]) -> Answer {
    answer(user, password, challenge, &random::<16>()[..])
}

/// Looks for the proof of the server in its last message.
pub(crate) fn proven(message: &[u8], expected: &str) -> bool {
    message
        .strip_prefix(b"S=")
        .and_then(|rest| rest.get(..40))
        .is_some_and(|sum| same(&sum.to_ascii_uppercase(), expected.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn the_example_of_rfc_2759() {
        let theirs = hex("5B5D7C7D7B3F2F3E3C2C602132262628");
        let ours = hex("21402324255E262A28295F2B3A337C7E");
        for user in ["User", "OFFICE\\User"] {
            let answer = answer(user, "clientPass", &theirs, &ours);
            assert_eq!(answer.value[..16], ours);
            assert_eq!(
                answer.value[24..48],
                hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
            );
            assert_eq!(answer.expected, "407A5589115FD0D6209F510FE9C04566932CDA56");
        }
        assert!(proven(
            b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=welcome",
            "407A5589115FD0D6209F510FE9C04566932CDA56"
        ));
        assert!(!proven(b"S=", "407A5589115FD0D6209F510FE9C04566932CDA56"));
        assert!(!proven(
            b"S=507A5589115FD0D6209F510FE9C04566932CDA56",
            "407A5589115FD0D6209F510FE9C04566932CDA56"
        ));
    }

    #[test]
    fn the_answer_of_rfc_1994_is_a_hash_of_all_three() {
        let secret = random::<9>();
        let one = chap(1, &secret[..], b"challenge");
        assert_eq!(one.len(), 16);
        assert_eq!(one, chap(1, &secret[..], b"challenge"));
        assert_ne!(one, chap(2, &secret[..], b"challenge"));
        assert_ne!(one, chap(1, &secret[..8], b"challenge"));
        assert_ne!(one, chap(1, &secret[..], b"another"));
    }
}
