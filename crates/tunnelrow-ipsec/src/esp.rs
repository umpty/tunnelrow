//! ESP, RFC 4303, for datagrams of UDP: one pair of keys, and what they protect.

use crate::suite::{Check, Cipher, Hash, Key, Secret, same};
use std::time::{Duration, Instant};

const HEAD: usize = 8;
const WINDOW: u32 = 1024;
/// Bytes under one key of a cipher with small blocks, long before two of them are likely to be the same.
const MOST_SMALL: u64 = 1 << 30;
const WORDS: usize = 1024 / 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub cipher: Cipher,
    pub check: Hash,
}

impl Suite {
    pub fn keys(self) -> usize {
        self.cipher.key() + self.check.size()
    }

    /// The most that is added to a packet: numbers, the start, padding with its length, and the check.
    pub fn overhead(self) -> usize {
        HEAD + self.cipher.block() + self.cipher.block() + 1 + self.check.check()
    }

    pub fn weak(self) -> bool {
        self.cipher.weak()
    }
}

/// Which numbers have been seen. A packet is taken once.
#[derive(Clone)]
struct Window {
    last: u32,
    seen: [u64; WORDS],
}

impl Window {
    fn place(number: u32) -> (usize, u64) {
        let bit = number % WINDOW;
        ((bit / 64) as usize, 1 << (bit % 64))
    }

    fn fresh(&self, number: u32) -> bool {
        let (word, bit) = Self::place(number);
        number != 0
            && (number > self.last || self.last - number < WINDOW && self.seen[word] & bit == 0)
    }

    fn take(&mut self, number: u32) {
        if number > self.last {
            if number - self.last >= WINDOW {
                self.seen = [0; WORDS];
            } else {
                for skipped in self.last + 1..number {
                    let (word, bit) = Self::place(skipped);
                    self.seen[word] &= !bit;
                }
            }
            self.last = number;
        }
        let (word, bit) = Self::place(number);
        self.seen[word] |= bit;
    }
}

struct Side {
    spi: u32,
    key: Key,
    check: Check,
}

impl Side {
    fn new(suite: Suite, spi: u32, keys: &Secret) -> Option<Self> {
        let (key, check) = keys.get(..suite.keys())?.split_at(suite.cipher.key());
        Some(Self {
            spi,
            key: Key::new(suite.cipher, key)?,
            check: Check::new(suite.check, check),
        })
    }
}

/// The keys of both directions.
pub struct Pair {
    suite: Suite,
    ours: Side,
    theirs: Side,
    sent: u32,
    /// In both directions.
    bytes: u64,
    window: Window,
    pub made: Instant,
    pub life: Duration,
    /// Since when newer keys are used.
    pub replaced: Option<Instant>,
}

impl Pair {
    /// `ours` is the number that we chose, for what comes in. `None` when the keys are too short.
    pub fn new(
        suite: Suite,
        ours: (u32, &Secret),
        theirs: (u32, &Secret),
        now: Instant,
        life: Duration,
    ) -> Option<Self> {
        Some(Self {
            suite,
            ours: Side::new(suite, ours.0, ours.1)?,
            theirs: Side::new(suite, theirs.0, theirs.1)?,
            sent: 0,
            bytes: 0,
            window: Window {
                last: 0,
                seen: [0; WORDS],
            },
            made: now,
            life,
            replaced: None,
        })
    }

    pub fn ours(&self) -> u32 {
        self.ours.spi
    }

    pub fn theirs(&self) -> u32 {
        self.theirs.spi
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Few numbers are left: new keys are needed, whatever the clock says.
    pub fn worn(&self) -> bool {
        self.sent > u32::MAX / 4 * 3
            || self.window.last > u32::MAX / 4 * 3
            || self.suite.cipher.block() < 16 && self.bytes > MOST_SMALL
    }

    /// `None` when every number was used. A number is never used twice.
    pub fn seal(&mut self, protocol: u8, data: &[u8]) -> Option<Vec<u8>> {
        let number = self.sent.checked_add(1)?;
        let block = self.suite.cipher.block();
        let padding = (block - (data.len() + 2) % block) % block;
        let length = data.len() + padding + 2;
        let check = self.suite.check.check();
        let mut out = Vec::with_capacity(HEAD + block + length + check);
        out.extend(self.theirs.spi.to_be_bytes());
        out.extend(number.to_be_bytes());
        let start = crate::suite::random::<16>();
        out.extend(&start[..block]);
        out.extend(data);
        out.extend((1..=padding).filter_map(|at| u8::try_from(at).ok()));
        out.extend([u8::try_from(padding).ok()?, protocol]);
        let body = &mut out[HEAD + block..];
        if !self.theirs.key.encrypt(&start[..block], body) {
            return None;
        }
        let mut sum = self.theirs.check.clone();
        sum.update(&out);
        out.extend(&sum.finish()[..check]);
        self.sent = number;
        self.bytes += data.len() as u64;
        Some(out)
    }

    /// The protocol and the data of a packet that proves to be from the other side, and is new.
    pub fn open(&mut self, packet: &[u8]) -> Option<(u8, Vec<u8>)> {
        let block = self.suite.cipher.block();
        let body = packet.len().checked_sub(self.suite.check.check())?;
        let (signed, check) = packet.split_at(body);
        let start = signed.get(HEAD..HEAD + block)?;
        let number = u32::from_be_bytes(signed[4..8].try_into().ok()?);
        if signed[..4] != self.ours.spi.to_be_bytes() || !self.window.fresh(number) {
            return None;
        }
        let mut sum = self.ours.check.clone();
        sum.update(signed);
        if !same(&sum.finish()[..check.len()], check) {
            return None;
        }
        self.window.take(number);
        self.bytes += packet.len() as u64;
        let mut data = signed[HEAD + block..].to_vec();
        if data.is_empty() || !self.ours.key.decrypt(start, &mut data) {
            return None;
        }
        let protocol = data.pop()?;
        let padding = usize::from(data.pop()?);
        data.truncate(data.len().checked_sub(padding)?);
        Some((protocol, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SUITES: [(Cipher, Hash); 5] = [
        (Cipher::Aes128, Hash::Sha1),
        (Cipher::Aes192, Hash::Sha384),
        (Cipher::Aes256, Hash::Sha256),
        (Cipher::Aes256, Hash::Sha512),
        (Cipher::TripleDes, Hash::Sha1),
    ];

    fn sides(suite: Suite) -> (Pair, Pair) {
        let key = |byte: u8| {
            let bytes = (0..suite.keys()).map(|at| byte.wrapping_add(u8::try_from(at).unwrap()));
            Secret::new(bytes.collect())
        };
        let (one, two, now) = (key(1), key(77), Instant::now());
        let life = Duration::from_secs(100);
        let new = |ours, theirs| Pair::new(suite, ours, theirs, now, life).unwrap();
        (new((300, &one), (400, &two)), new((400, &two), (300, &one)))
    }

    #[test]
    fn a_packet_is_taken_once_and_only_whole() {
        for (cipher, check) in SUITES {
            let suite = Suite { cipher, check };
            let (mut here, mut there) = sides(suite);
            for size in [0, 1, 13, 14, 15, 16, 1400] {
                let data = vec![7; size];
                let sealed = here.seal(17, &data).unwrap();
                assert!(sealed.len() <= size + suite.overhead());
                assert!(!sealed.windows(14).any(|part| part == [7; 14]));
                for at in [0, 5, 9, sealed.len() / 2, sealed.len() - 1] {
                    let mut broken = sealed.clone();
                    broken[at] ^= 1;
                    assert_eq!(there.open(&broken), None);
                }
                // The same again looks different from its first block on.
                let again = here.seal(17, &data).unwrap();
                let (from, block) = (HEAD, cipher.block());
                assert_ne!(again[from..from + block], sealed[from..from + block]);
                assert_ne!(again[from + block..], sealed[from + block..]);
                assert_eq!(there.open(&sealed), Some((17, data)));
                assert_eq!(there.open(&sealed), None);
            }
        }
    }

    #[test]
    fn a_late_packet_is_taken_and_a_very_late_one_is_not() {
        let suite = Suite {
            cipher: Cipher::Aes256,
            check: Hash::Sha256,
        };
        let (mut here, mut there) = sides(suite);
        let sent: Vec<Vec<u8>> = (0..3000).map(|_| here.seal(17, b"x").unwrap()).collect();
        assert!(there.open(&sent[10]).is_some());
        assert!(there.open(&sent[3]).is_some());
        assert!(there.open(&sent[1500]).is_some());
        assert!(there.open(&sent[1500 - 1023]).is_some());
        assert!(there.open(&sent[1500 - 1024]).is_none());
        assert!(there.open(&sent[1499]).is_some());
        assert!(there.open(&sent[1499]).is_none());
        assert!(there.open(&sent[2999]).is_some());
        assert!(there.open(&sent[1500]).is_none());
    }

    #[test]
    fn numbers_never_start_again() {
        let suite = Suite {
            cipher: Cipher::Aes128,
            check: Hash::Sha1,
        };
        let (mut here, _) = sides(suite);
        assert!(!here.worn());
        here.sent = u32::MAX - 1;
        assert!(here.worn());
        assert!(here.seal(17, b"x").is_some());
        assert!(here.seal(17, b"x").is_none());
    }

    #[test]
    fn small_blocks_get_new_keys_after_a_while() {
        for (cipher, is_worn) in [(Cipher::TripleDes, true), (Cipher::Aes128, false)] {
            let check = Hash::Sha1;
            let (mut here, mut there) = sides(Suite { cipher, check });
            (here.bytes, there.bytes) = (MOST_SMALL - 1, MOST_SMALL - 1);
            assert!(!here.worn() && !there.worn());
            let sealed = here.seal(17, b"xx").unwrap();
            there.open(&sealed).unwrap();
            assert_eq!((here.worn(), there.worn()), (is_worn, is_worn));
        }
    }

    proptest! {
        #[test]
        fn noise_is_dropped(noise in proptest::collection::vec(any::<u8>(), 0..200)) {
            let (_, mut there) = sides(Suite { cipher: Cipher::Aes256, check: Hash::Sha1 });
            prop_assert_eq!(there.open(&noise), None);
        }
    }
}
