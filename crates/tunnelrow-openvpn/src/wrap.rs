//! What is around each message of the control channel: nothing, a signature, or encryption.

use crate::keys::{self, Block};
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ring::hmac;
use tunnelrow_core::profile::{Digest, Hidden};
use zeroize::Zeroizing;

/// The kind of message with the number of the key, and the number of the session.
pub(crate) const HEAD: usize = 9;
const STAMP: usize = 8;
const TAG: usize = 32;

/// Remembers which numbers came by, so that nobody can play back a message or packet.
#[derive(Default)]
pub(crate) struct Window {
    highest: u64,
    seen: u128,
}

impl Window {
    /// True for a number that is new. Numbers can come out of order within a small distance.
    pub(crate) fn admit(&mut self, number: u64) -> bool {
        if number == 0 {
            return false;
        }
        if number > self.highest {
            let step = number - self.highest;
            self.seen = if step < 128 { self.seen << step } else { 0 } | 1;
            self.highest = number;
            return true;
        }
        let bit = match self.highest - number {
            distance @ 0..128 => 1_u128 << distance,
            _ => return false,
        };
        let new = self.seen & bit == 0;
        self.seen |= bit;
        new
    }
}

struct Pair {
    cipher: Zeroizing<[u8; 32]>,
    sign: hmac::Key,
}

enum How {
    Plain,
    Signed { out: hmac::Key, back: hmac::Key },
    Encrypted { out: Pair, back: Pair },
}

pub(crate) struct Wrap {
    how: How,
    number: u32,
    window: Window,
    /// Goes along with the first message, so that the server finds the key.
    sealed: Option<Vec<u8>>,
}

pub(crate) struct Message {
    pub(crate) kind: u8,
    pub(crate) key: u8,
    pub(crate) session: [u8; 8],
    pub(crate) body: Vec<u8>,
}

pub(crate) fn algorithm(digest: Digest) -> hmac::Algorithm {
    match digest {
        Digest::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        Digest::Sha256 => hmac::HMAC_SHA256,
        Digest::Sha384 => hmac::HMAC_SHA384,
        Digest::Sha512 => hmac::HMAC_SHA512,
    }
}

pub(crate) fn signer(digest: Digest, key: &[u8]) -> hmac::Key {
    let algorithm = algorithm(digest);
    let length = algorithm.digest_algorithm().output_len();
    hmac::Key::new(algorithm, &key[..length.min(key.len())])
}

fn pair(block: &Block, direction: usize) -> Pair {
    let mut cipher = Zeroizing::new([0; 32]);
    cipher.copy_from_slice(&keys::part(block, direction, false)[..32]);
    Pair {
        cipher,
        sign: hmac::Key::new(hmac::HMAC_SHA256, &keys::part(block, direction, true)[..32]),
    }
}

fn cross(key: &[u8; 32], tag: &[u8], data: &mut [u8]) -> Option<()> {
    let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(key, tag.get(..16)?).ok()?;
    cipher.apply_keystream(data);
    Some(())
}

impl Wrap {
    /// `None` when the key is not one.
    pub(crate) fn new(hidden: Option<(Hidden, &str)>, digest: Digest) -> Option<Self> {
        let (how, sealed) = match hidden {
            None => (How::Plain, None),
            Some((Hidden::Signed(direction), text)) => {
                let block = keys::fixed(text)?;
                // Without a direction both sides use the same key.
                let (out, back) =
                    direction.map_or((0, 0), |one| (usize::from(one), usize::from(!one)));
                let signer = |direction| signer(digest, keys::part(&block, direction, true));
                let (out, back) = (signer(out), signer(back));
                (How::Signed { out, back }, None)
            }
            Some((Hidden::Encrypted, text)) => {
                let block = keys::fixed(text)?;
                let (out, back) = (pair(&block, 1), pair(&block, 0));
                (How::Encrypted { out, back }, None)
            }
            Some((Hidden::Own, text)) => {
                let (block, sealed) = keys::own(text)?;
                let (out, back) = (pair(&block, 1), pair(&block, 0));
                (How::Encrypted { out, back }, Some(sealed))
            }
        };
        Some(Self {
            how,
            number: 0,
            window: Window::default(),
            sealed,
        })
    }

    /// The same wrap from the side of the server.
    #[cfg(any(test, feature = "lab"))]
    pub(crate) fn turn(&mut self) {
        self.how = match std::mem::replace(&mut self.how, How::Plain) {
            How::Plain => How::Plain,
            How::Signed { out, back } => How::Signed {
                out: back,
                back: out,
            },
            How::Encrypted { out, back } => How::Encrypted {
                out: back,
                back: out,
            },
        };
    }

    pub(crate) fn sealed(&self) -> Option<&[u8]> {
        self.sealed.as_deref()
    }

    pub(crate) fn seal(&mut self, head: [u8; HEAD], body: &[u8], seconds: u32) -> Vec<u8> {
        self.number = self.number.wrapping_add(1);
        let stamp = [self.number.to_be_bytes(), seconds.to_be_bytes()].concat();
        match &self.how {
            How::Plain => [&head[..], body].concat(),
            How::Signed { out, .. } => {
                let tag = hmac::sign(out, &[&stamp, &head[..], body].concat());
                [&head[..], tag.as_ref(), &stamp, body].concat()
            }
            How::Encrypted { out, .. } => {
                let tag = hmac::sign(&out.sign, &[&head[..], &stamp, body].concat());
                let mut data = body.to_vec();
                // The key has the right length, so this cannot fail.
                let _ = cross(&out.cipher, tag.as_ref(), &mut data);
                [&head[..], &stamp, tag.as_ref(), &data].concat()
            }
        }
    }

    /// Opens a message. `None` for one that is not from the server, or that was here before.
    pub(crate) fn open(&mut self, data: &[u8]) -> Option<Message> {
        let (head, rest) = data.split_first_chunk::<HEAD>()?;
        let (stamp, body) = match &self.how {
            How::Plain => (None, rest.to_vec()),
            How::Signed { back, .. } => {
                let length = back.algorithm().digest_algorithm().output_len();
                let (tag, rest) = rest.split_at_checked(length)?;
                let (stamp, body) = rest.split_first_chunk::<STAMP>()?;
                hmac::verify(back, &[&stamp[..], head, body].concat(), tag).ok()?;
                (Some(*stamp), body.to_vec())
            }
            How::Encrypted { back, .. } => {
                let (stamp, rest) = rest.split_first_chunk::<STAMP>()?;
                let (tag, data) = rest.split_at_checked(TAG)?;
                let mut body = data.to_vec();
                cross(&back.cipher, tag, &mut body)?;
                hmac::verify(&back.sign, &[&head[..], stamp, &body].concat(), tag).ok()?;
                (Some(*stamp), body)
            }
        };
        if let Some(stamp) = stamp {
            // Numbers begin again with a later time.
            let number = u64::from(u32::from_be_bytes([stamp[0], stamp[1], stamp[2], stamp[3]]));
            let seconds = u64::from(u32::from_be_bytes([stamp[4], stamp[5], stamp[6], stamp[7]]));
            if !self.window.admit(seconds << 32 | number) {
                return None;
            }
        }
        let mut session = [0; 8];
        session.copy_from_slice(&head[1..]);
        Some(Message {
            kind: head[0] >> 3,
            key: head[0] & 7,
            session,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        let lines: String = (0..16)
            .map(|line| format!("{line:02x}").repeat(16) + "\n")
            .collect();
        format!("-----BEGIN OpenVPN Static key V1-----\n{lines}-----END OpenVPN Static key V1-----")
    }

    fn turned(mut wrap: Wrap) -> Wrap {
        wrap.turn();
        wrap
    }

    #[test]
    fn only_the_other_side_opens_it_and_only_once() {
        for hidden in [
            Hidden::Signed(Some(true)),
            Hidden::Signed(None),
            Hidden::Encrypted,
        ] {
            let make = || Wrap::new(Some((hidden, &key())), Digest::Sha512).unwrap();
            let (mut client, mut server) = (make(), turned(make()));
            let sent = client.seal([7 << 3, 1, 2, 3, 4, 5, 6, 7, 8], b"hello", 1_700_000_000);
            for at in 0..sent.len() {
                let mut changed = sent.clone();
                changed[at] ^= 1;
                assert!(server.open(&changed).is_none(), "{hidden:?} {at}");
            }
            let message = server.open(&sent).unwrap();
            assert_eq!((message.kind, message.body.as_slice()), (7, &b"hello"[..]));
            assert!(server.open(&sent).is_none());
            for length in 0..sent.len() {
                assert!(server.open(&sent[..length]).is_none());
            }
        }
    }

    #[test]
    fn a_window_takes_each_number_once() {
        let mut window = Window::default();
        assert!(!window.admit(0));
        for (number, new) in [
            (5, true),
            (5, false),
            (3, true),
            (3, false),
            (200, true),
            (72, false),
            (73, true),
        ] {
            assert_eq!(window.admit(number), new, "{number}");
        }
    }
}
