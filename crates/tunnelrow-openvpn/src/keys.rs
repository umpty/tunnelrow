//! Key material: files with static keys, and the way from what both sides chose to the keys for packets.

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use ring::hmac as fast;
use zeroize::Zeroizing;

pub(crate) const KEYS: usize = 256;

/// Two pairs of 64 bytes for a cipher and 64 for a signature.
pub(crate) type Block = Zeroizing<[u8; KEYS]>;

/// The part of a block for a cipher (`false`) or a signature (`true`), of one of the two directions.
pub(crate) fn part(block: &[u8; KEYS], direction: usize, signs: bool) -> &[u8] {
    let start = (direction & 1) * 128 + usize::from(signs) * 64;
    &block[start..start + 64]
}

fn between<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (begin, end) = (
        format!("-----BEGIN {name}-----"),
        format!("-----END {name}-----"),
    );
    let (_, rest) = text.split_once(&begin)?;
    Some(rest.split_once(&end)?.0)
}

/// Reads the file of `tls-auth` and `tls-crypt`.
pub(crate) fn fixed(text: &str) -> Option<Block> {
    let inside = between(text, "OpenVPN Static key V1")?;
    let mut block = Zeroizing::new([0; KEYS]);
    let mut digits = inside.bytes().filter(|byte| !byte.is_ascii_whitespace());
    for byte in block.iter_mut() {
        let mut half = || char::from(digits.next()?).to_digit(16);
        *byte = u8::try_from(half()? * 16 + half()?).ok()?;
    }
    digits.next().is_none().then_some(block)
}

/// Reads the file of `tls-crypt-v2`: the key, and the same key in a form that only the server can open.
pub(crate) fn own(text: &str) -> Option<(Block, Vec<u8>)> {
    use base64::Engine;
    let inside = between(text, "OpenVPN tls-crypt-v2 client key")?;
    let plain: Zeroizing<String> = Zeroizing::new(inside.split_whitespace().collect());
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(plain.as_bytes())
            .ok()?,
    );
    let (key, sealed) = bytes.split_at_checked(KEYS)?;
    let mut block = Zeroizing::new([0; KEYS]);
    block.copy_from_slice(key);
    // Its last two bytes are its length.
    let length = sealed
        .last_chunk::<2>()
        .map(|end| u16::from_be_bytes(*end))?;
    (usize::from(length) == sealed.len() && sealed.len() <= 1024).then(|| (block, sealed.to_vec()))
}

/// The function that TLS 1.0 made keys with. Servers before 2.6 know no other one.
fn stretch(secret: &[u8], label: &[u8], seeds: &[&[u8]], out: &mut [u8]) {
    let half = secret.len().div_ceil(2);
    let seed = [&[label], seeds].concat().concat();
    let one = |data: &[&[u8]]| -> Vec<u8> {
        let Ok(mut mac) = Hmac::<Md5>::new_from_slice(&secret[..half]) else {
            return Vec::new();
        };
        for part in data {
            mac.update(part);
        }
        mac.finalize().into_bytes().to_vec()
    };
    let key = fast::Key::new(
        fast::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret[secret.len() - half..],
    );
    let other = |data: &[&[u8]]| -> Vec<u8> {
        let mut context = fast::Context::with_key(&key);
        for part in data {
            context.update(part);
        }
        context.sign().as_ref().to_vec()
    };
    out.fill(0);
    add(out, &seed, &one);
    add(out, &seed, &other);
}

fn add(out: &mut [u8], seed: &[u8], sign: &dyn Fn(&[&[u8]]) -> Vec<u8>) {
    let mut chain = Zeroizing::new(sign(&[seed]));
    let mut at = 0;
    while at < out.len() && !chain.is_empty() {
        let block = Zeroizing::new(sign(&[&chain, seed]));
        for (to, from) in out[at..].iter_mut().zip(block.iter()) {
            *to ^= from;
        }
        at += block.len();
        chain = Zeroizing::new(sign(&[&chain]));
    }
}

/// What the client chose at random for one agreement.
pub(crate) struct Chosen {
    pub(crate) secret: Zeroizing<[u8; 48]>,
    pub(crate) first: [u8; 32],
    pub(crate) second: [u8; 32],
}

pub(crate) fn agree(
    client: &Chosen,
    server: (&[u8; 32], &[u8; 32]),
    sessions: (&[u8; 8], &[u8; 8]),
) -> Block {
    let mut master = Zeroizing::new([0; 48]);
    stretch(
        client.secret.as_ref(),
        b"OpenVPN master secret",
        &[&client.first, server.0],
        master.as_mut(),
    );
    let mut block = Zeroizing::new([0; KEYS]);
    stretch(
        master.as_ref(),
        b"OpenVPN key expansion",
        &[&client.second, server.1, sessions.0, sessions.1],
        block.as_mut(),
    );
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stretches_like_tls() {
        // The known answer that goes round for this function, for a secret of 48 and a seed of 64 bytes.
        let mut out = [0; 104];
        stretch(&[0xab; 48], b"PRF Testvector", &[&[0xcd; 64]], &mut out);
        assert_eq!(out[..8], [0xd3, 0xd4, 0xd1, 0xe3, 0x49, 0xb5, 0xd5, 0x15]);
        assert_eq!(out[100..], [0xa8, 0xc9, 0xa0, 0x13]);
    }

    #[test]
    fn reads_only_whole_keys() {
        let line = "0f".repeat(16) + "\n";
        let file = |lines: usize| {
            format!(
                "#\n-----BEGIN OpenVPN Static key V1-----\n{}-----END OpenVPN Static key V1-----\n",
                line.repeat(lines)
            )
        };
        assert_eq!(fixed(&file(16)).unwrap()[..], [0x0f; KEYS]);
        for bad in [
            file(15),
            file(17),
            file(16).replace("0f", "0g"),
            String::new(),
        ] {
            assert!(fixed(&bad).is_none());
        }
        assert!(own("-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 client key-----").is_none());
    }
}
