//! The packets themselves: numbered, encrypted, and with a mark that they are not compressed.

use crate::keys::{self, Block};
use crate::lzo;
use crate::wrap::{Window, signer};
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, hmac};
use tunnelrow_core::profile::{Digest, Framing};
use zeroize::Zeroizing;

const DATA: u8 = 6;
const DATA_WITH_PEER: u8 = 9;
const TAG: usize = 16;
/// The largest number of bytes around a packet, with the largest signature and padding.
pub(crate) const OVERHEAD: u16 = 4 + 1 + 4 + 16 + 16;
const NOT_COMPRESSED: u8 = 0xfa;
const NOT_COMPRESSED_SWAPPED: u8 = 0xfb;
const LZO: u8 = 0x66;
const LZ4_SWAPPED: u8 = 0x69;
const SECOND_MARK: u8 = 0x50;
/// From here on new keys are needed: a number is never used twice.
const MOST_PACKETS: u32 = 0xf000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cipher {
    Gcm128,
    Gcm256,
    ChaCha,
    Cbc128,
    Cbc192,
    Cbc256,
}

/// Those that are offered when the file names none. AES with 192 bits in GCM is not in `ring`.
pub(crate) const USUAL: &[Cipher] = &[Cipher::Gcm256, Cipher::Gcm128, Cipher::ChaCha];

impl Cipher {
    pub(crate) fn named(name: &str) -> Option<Self> {
        Some(match name.to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Self::Gcm128,
            "AES-256-GCM" => Self::Gcm256,
            "CHACHA20-POLY1305" => Self::ChaCha,
            "AES-128-CBC" => Self::Cbc128,
            "AES-192-CBC" => Self::Cbc192,
            "AES-256-CBC" => Self::Cbc256,
            _ => return None,
        })
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Gcm128 => "AES-128-GCM",
            Self::Gcm256 => "AES-256-GCM",
            Self::ChaCha => "CHACHA20-POLY1305",
            Self::Cbc128 => "AES-128-CBC",
            Self::Cbc192 => "AES-192-CBC",
            Self::Cbc256 => "AES-256-CBC",
        }
    }
}

struct Sealed {
    out: aead::LessSafeKey,
    back: aead::LessSafeKey,
    /// The part of the number of a message that both sides keep to themselves.
    ends: [[u8; 8]; 2],
}

struct Old {
    cipher: Cipher,
    out: Zeroizing<Vec<u8>>,
    back: Zeroizing<Vec<u8>>,
    signs: hmac::Key,
    checks: hmac::Key,
}

enum How {
    Sealed(Box<Sealed>),
    Old(Box<Old>),
}

/// The keys of one agreement.
pub(crate) struct Keys {
    how: How,
    /// The first byte of each packet, with the number of the peer when the server gave one.
    head: Vec<u8>,
    number: u32,
    window: Window,
}

fn unbound(algorithm: &'static aead::Algorithm, key: &[u8]) -> Option<aead::LessSafeKey> {
    let key = aead::UnboundKey::new(algorithm, key.get(..algorithm.key_len())?).ok()?;
    Some(aead::LessSafeKey::new(key))
}

fn encrypt(cipher: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    Some(match cipher {
        Cipher::Cbc128 => cbc::Encryptor::<Aes128>::new_from_slices(key.get(..16)?, iv)
            .ok()?
            .encrypt_padded_vec::<Pkcs7>(data),
        Cipher::Cbc192 => cbc::Encryptor::<Aes192>::new_from_slices(key.get(..24)?, iv)
            .ok()?
            .encrypt_padded_vec::<Pkcs7>(data),
        Cipher::Cbc256 => cbc::Encryptor::<Aes256>::new_from_slices(key.get(..32)?, iv)
            .ok()?
            .encrypt_padded_vec::<Pkcs7>(data),
        _ => return None,
    })
}

fn decrypt(cipher: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    match cipher {
        Cipher::Cbc128 => cbc::Decryptor::<Aes128>::new_from_slices(key.get(..16)?, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(data)
            .ok(),
        Cipher::Cbc192 => cbc::Decryptor::<Aes192>::new_from_slices(key.get(..24)?, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(data)
            .ok(),
        Cipher::Cbc256 => cbc::Decryptor::<Aes256>::new_from_slices(key.get(..32)?, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(data)
            .ok(),
        _ => None,
    }
}

impl Keys {
    pub(crate) fn new(
        block: &Block,
        cipher: Cipher,
        digest: Digest,
        key: u8,
        peer: Option<u32>,
    ) -> Option<Self> {
        let sealed = |algorithm| {
            let end = |direction| {
                let mut end = [0; 8];
                end.copy_from_slice(&keys::part(block, direction, true)[..8]);
                end
            };
            Some(How::Sealed(Box::new(Sealed {
                out: unbound(algorithm, keys::part(block, 0, false))?,
                back: unbound(algorithm, keys::part(block, 1, false))?,
                ends: [end(0), end(1)],
            })))
        };
        let how = match cipher {
            Cipher::Gcm128 => sealed(&aead::AES_128_GCM)?,
            Cipher::Gcm256 => sealed(&aead::AES_256_GCM)?,
            Cipher::ChaCha => sealed(&aead::CHACHA20_POLY1305)?,
            Cipher::Cbc128 | Cipher::Cbc192 | Cipher::Cbc256 => How::Old(Box::new(Old {
                cipher,
                out: Zeroizing::new(keys::part(block, 0, false).to_vec()),
                back: Zeroizing::new(keys::part(block, 1, false).to_vec()),
                signs: signer(digest, keys::part(block, 0, true)),
                checks: signer(digest, keys::part(block, 1, true)),
            })),
        };
        let head = match peer {
            Some(peer) => (u32::from(DATA_WITH_PEER << 3 | key) << 24 | peer & 0x00ff_ffff)
                .to_be_bytes()
                .to_vec(),
            None => vec![DATA << 3 | key],
        };
        Some(Self {
            how,
            head,
            number: 0,
            window: Window::default(),
        })
    }

    /// As after that many packets, for tests.
    #[cfg(any(test, feature = "lab"))]
    pub(crate) fn wear_out(&mut self, number: u32) {
        self.number = number;
    }

    pub(crate) fn is_used_up(&self) -> bool {
        self.number >= MOST_PACKETS
    }

    pub(crate) fn seal(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        self.number = self.number.checked_add(1)?;
        let number = self.number.to_be_bytes();
        match &self.how {
            How::Sealed(keys) => {
                let nonce = nonce(number, keys.ends[0]);
                let mut body = data.to_vec();
                let seen = self.seen(number);
                let tag = keys
                    .out
                    .seal_in_place_separate_tag(nonce, aead::Aad::from(seen), &mut body)
                    .ok()?;
                Some([&self.head, &number[..], tag.as_ref(), &body].concat())
            }
            How::Old(keys) => {
                let mut iv = [0; 16];
                SystemRandom::new().fill(&mut iv).ok()?;
                let body = encrypt(keys.cipher, &keys.out, &iv, &[&number[..], data].concat())?;
                let body = [&iv[..], &body].concat();
                let tag = hmac::sign(&keys.signs, &body);
                Some([&self.head, tag.as_ref(), &body].concat())
            }
        }
    }

    /// What is signed besides the packet. Packets without a peer leave their first byte out.
    fn seen(&self, number: [u8; 4]) -> Vec<u8> {
        if self.head.len() == 4 {
            [&self.head[..], &number].concat()
        } else {
            number.to_vec()
        }
    }

    /// `None` for a packet that is not from the server, or that was here before.
    pub(crate) fn open(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let with_peer = data.first()? >> 3 == DATA_WITH_PEER;
        let (head, rest) = data.split_at_checked(if with_peer { 4 } else { 1 })?;
        let (number, body) = match &self.how {
            How::Sealed(keys) => {
                let (number, rest) = rest.split_first_chunk::<4>()?;
                let (tag, body) = rest.split_at_checked(TAG)?;
                let seen = if with_peer { head } else { &[] };
                let seen = [seen, number].concat();
                let mut body = [body, tag].concat();
                let length = keys
                    .back
                    .open_in_place(
                        nonce(*number, keys.ends[1]),
                        aead::Aad::from(seen),
                        &mut body,
                    )
                    .ok()?
                    .len();
                body.truncate(length);
                (*number, body)
            }
            How::Old(keys) => {
                let length = keys.checks.algorithm().digest_algorithm().output_len();
                let (tag, rest) = rest.split_at_checked(length)?;
                hmac::verify(&keys.checks, rest, tag).ok()?;
                let (iv, body) = rest.split_at_checked(16)?;
                let body = decrypt(keys.cipher, &keys.back, iv, body)?;
                let (number, body) = body.split_first_chunk::<4>()?;
                (*number, body.to_vec())
            }
        };
        self.window
            .admit(u64::from(u32::from_be_bytes(number)))
            .then_some(body)
    }
}

fn nonce(number: [u8; 4], end: [u8; 8]) -> aead::Nonce {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&number);
    nonce[4..].copy_from_slice(&end);
    aead::Nonce::assume_unique_for_key(nonce)
}

/// Adds the mark that a packet is not compressed.
pub(crate) fn frame(framing: Option<Framing>, packet: &[u8]) -> Vec<u8> {
    match (framing, packet.split_first()) {
        (Some(Framing::Lzo), _) => [&[NOT_COMPRESSED], packet].concat(),
        (Some(Framing::Stub), Some((first, rest))) => {
            [&[NOT_COMPRESSED_SWAPPED], rest, &[*first]].concat()
        }
        (Some(Framing::Stub2), Some((&SECOND_MARK, _))) => [&[SECOND_MARK, 0], packet].concat(),
        _ => packet.to_vec(),
    }
}

/// The largest packet that comes out of a compressed one.
const LARGEST: usize = 1 << 16;

fn lz4(data: &[u8]) -> Option<Vec<u8>> {
    let packet = lz4_flex::block::decompress(data, LARGEST).ok()?;
    (!packet.is_empty()).then_some(packet)
}

/// Takes that mark away, and opens what an old server compressed although nobody asked for it.
pub(crate) fn unframe(framing: Option<Framing>, mut data: Vec<u8>) -> Option<Vec<u8>> {
    let first = *data.first()?;
    match framing {
        None => Some(data),
        Some(Framing::Stub2) if first != SECOND_MARK => Some(data),
        Some(Framing::Stub2) => match *data.get(1)? {
            0 => Some(data.split_off(2)),
            1 => lz4(&data[2..]),
            _ => None,
        },
        Some(Framing::Lzo | Framing::Stub) if first == LZO => lzo::open(&data[1..], LARGEST),
        Some(Framing::Lzo | Framing::Stub) if first == NOT_COMPRESSED => Some(data.split_off(1)),
        Some(Framing::Lzo | Framing::Stub) if first == NOT_COMPRESSED_SWAPPED => {
            data[0] = data.pop().filter(|_| !data.is_empty())?;
            Some(data)
        }
        Some(Framing::Lzo | Framing::Stub) if first == LZ4_SWAPPED => {
            data[0] = data.pop().filter(|_| !data.is_empty())?;
            lz4(&data)
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn block() -> Block {
        let mut block = Zeroizing::new([0; keys::KEYS]);
        for (byte, value) in block.iter_mut().zip(0_u8..=255) {
            *byte = value;
        }
        block
    }

    fn turned(block: &Block) -> Block {
        let mut other = block.clone();
        other.rotate_left(128);
        other
    }

    #[test]
    fn a_packet_comes_out_once_and_unchanged() {
        for cipher in [
            Cipher::Gcm128,
            Cipher::Gcm256,
            Cipher::ChaCha,
            Cipher::Cbc128,
            Cipher::Cbc192,
            Cipher::Cbc256,
        ] {
            for peer in [None, Some(7)] {
                let make = |block| Keys::new(&block, cipher, Digest::Sha256, 3, peer).unwrap();
                let (mut client, mut server) = (make(block()), make(turned(&block())));
                for text in [&b"a packet"[..], &[1; 1400]] {
                    let sent = client.seal(text).unwrap();
                    assert!(sent.len() <= text.len() + usize::from(OVERHEAD) + 32);
                    for at in [0, 4, 5, sent.len() / 2, sent.len() - 1] {
                        let mut changed = sent.clone();
                        changed[at] ^= 1;
                        // The first byte is only signed when a peer is in it.
                        if at > 0 || peer.is_some() && !cipher.name().ends_with("CBC") {
                            assert!(server.open(&changed).is_none(), "{cipher:?} {at}");
                        }
                    }
                    assert_eq!(server.open(&sent).unwrap(), text);
                    assert!(server.open(&sent).is_none());
                }
                for length in 0..60 {
                    assert!(server.open(&vec![0; length]).is_none());
                }
            }
        }
    }

    #[test]
    fn the_mark_goes_on_and_off() {
        for framing in [
            None,
            Some(Framing::Lzo),
            Some(Framing::Stub),
            Some(Framing::Stub2),
        ] {
            for packet in [&[0x45, 1, 2, 3][..], &[0x50, 9], &[0x45]] {
                assert_eq!(unframe(framing, frame(framing, packet)).unwrap(), packet);
            }
        }
        // "hello" five times, as LZ4 writes it.
        let small = [
            &[0x5c, b'h', b'e', b'l', b'l', b'o', 5, 0][..],
            b"\x50hello",
        ]
        .concat();
        let large = b"hellohellohellohellohhello";
        assert_eq!(
            unframe(Some(Framing::Stub2), [&[0x50, 1], &small[..]].concat()).unwrap(),
            large
        );
        let swapped = [&[0x69][..], &small[1..], &small[..1]].concat();
        assert_eq!(unframe(Some(Framing::Stub), swapped).unwrap(), large);
        for bad in [&[0x66, 1, 2][..], &[0x69, 1], &[0x70, 1], &[0xfb], &[]] {
            assert!(unframe(Some(Framing::Stub), bad.to_vec()).is_none());
        }
        assert!(unframe(Some(Framing::Stub2), vec![0x50, 2, 2]).is_none());
    }
}
