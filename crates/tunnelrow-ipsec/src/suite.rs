//! The algorithms that IKE and ESP agree on. Every one of them comes from a library.

use crate::primes;
use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd, Resize};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Bytes that are wiped when they are dropped.
pub type Secret = Zeroizing<Vec<u8>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    TripleDes,
}

/// The hash behind the key derivation of IKE and behind the check of ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Modp1024,
    Modp1536,
    Modp2048,
    Modp3072,
    Modp4096,
}

impl Cipher {
    pub fn key(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 | Self::TripleDes => 24,
            Self::Aes256 => 32,
        }
    }

    pub fn block(self) -> usize {
        if self == Self::TripleDes { 8 } else { 16 }
    }

    pub fn weak(self) -> bool {
        self == Self::TripleDes
    }
}

impl Hash {
    pub fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The bytes of a check that ESP puts behind a packet.
    pub fn check(self) -> usize {
        match self {
            Self::Sha1 => 12,
            _ => self.size() / 2,
        }
    }

    pub fn of(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hash = D::new();
            for part in parts {
                hash.update(part);
            }
            hash.finalize().to_vec()
        }
        match self {
            Self::Sha1 => run::<Sha1>(parts),
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha384 => run::<Sha384>(parts),
            Self::Sha512 => run::<Sha512>(parts),
        }
    }

    pub fn keyed(self, key: &[u8], parts: &[&[u8]]) -> Secret {
        let mut check = Check::new(self, key);
        for part in parts {
            check.update(part);
        }
        check.finish()
    }
}

/// A hash with its key, ready to be copied for each packet.
#[derive(Clone)]
pub enum Check {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
}

impl Check {
    pub fn new(hash: Hash, key: &[u8]) -> Self {
        const ANY: &str = "a key of any length fits";
        match hash {
            Hash::Sha1 => Self::Sha1(Hmac::new_from_slice(key).expect(ANY)),
            Hash::Sha256 => Self::Sha256(Hmac::new_from_slice(key).expect(ANY)),
            Hash::Sha384 => Self::Sha384(Hmac::new_from_slice(key).expect(ANY)),
            Hash::Sha512 => Self::Sha512(Hmac::new_from_slice(key).expect(ANY)),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(check) => check.update(data),
            Self::Sha256(check) => check.update(data),
            Self::Sha384(check) => check.update(data),
            Self::Sha512(check) => check.update(data),
        }
    }

    pub fn finish(self) -> Secret {
        Zeroizing::new(match self {
            Self::Sha1(check) => check.finalize().into_bytes().to_vec(),
            Self::Sha256(check) => check.finalize().into_bytes().to_vec(),
            Self::Sha384(check) => check.finalize().into_bytes().to_vec(),
            Self::Sha512(check) => check.finalize().into_bytes().to_vec(),
        })
    }
}

/// Compares without telling by the time it takes where the difference is.
pub fn same(one: &[u8], other: &[u8]) -> bool {
    one.ct_eq(other).into()
}

/// A cipher with its key, in chained blocks.
#[derive(Clone)]
pub enum Key {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
    TripleDes(TdesEde3),
}

impl Key {
    pub fn new(cipher: Cipher, key: &[u8]) -> Option<Self> {
        Some(match cipher {
            Cipher::Aes128 => Self::Aes128(Aes128::new_from_slice(key).ok()?),
            Cipher::Aes192 => Self::Aes192(Aes192::new_from_slice(key).ok()?),
            Cipher::Aes256 => Self::Aes256(Aes256::new_from_slice(key).ok()?),
            Cipher::TripleDes => Self::TripleDes(TdesEde3::new_from_slice(key).ok()?),
        })
    }

    /// Encrypts whole blocks in place. False when they are not whole, or the start does not fit.
    pub fn encrypt(&self, start: &[u8], data: &mut [u8]) -> bool {
        fn run<C>(cipher: &C, start: &[u8], data: &mut [u8]) -> Option<()>
        where
            C: cbc::cipher::BlockCipherEncrypt + Clone,
        {
            let length = data.len();
            cbc::Encryptor::inner_iv_slice_init(cipher.clone(), start)
                .ok()?
                .encrypt_padded::<NoPadding>(data, length)
                .ok()
                .map(|_| ())
        }
        match self {
            Self::Aes128(cipher) => run(cipher, start, data),
            Self::Aes192(cipher) => run(cipher, start, data),
            Self::Aes256(cipher) => run(cipher, start, data),
            Self::TripleDes(cipher) => run(cipher, start, data),
        }
        .is_some()
    }

    pub fn decrypt(&self, start: &[u8], data: &mut [u8]) -> bool {
        fn run<C>(cipher: &C, start: &[u8], data: &mut [u8]) -> Option<()>
        where
            C: cbc::cipher::BlockCipherDecrypt + Clone,
        {
            cbc::Decryptor::inner_iv_slice_init(cipher.clone(), start)
                .ok()?
                .decrypt_padded::<NoPadding>(data)
                .ok()
                .map(|_| ())
        }
        match self {
            Self::Aes128(cipher) => run(cipher, start, data),
            Self::Aes192(cipher) => run(cipher, start, data),
            Self::Aes256(cipher) => run(cipher, start, data),
            Self::TripleDes(cipher) => run(cipher, start, data),
        }
        .is_some()
    }
}

impl Group {
    pub fn weak(self) -> bool {
        matches!(self, Self::Modp1024 | Self::Modp1536)
    }

    fn prime(self) -> &'static str {
        match self {
            Self::Modp1024 => primes::MODP1024,
            Self::Modp1536 => primes::MODP1536,
            Self::Modp2048 => primes::MODP2048,
            Self::Modp3072 => primes::MODP3072,
            Self::Modp4096 => primes::MODP4096,
        }
    }

    /// The bytes of a public value.
    pub fn size(self) -> usize {
        self.prime().len() / 2
    }

    fn bits(self) -> u32 {
        u32::try_from(self.size() * 8).unwrap_or(u32::MAX)
    }

    fn modulus(self) -> Odd<BoxedUint> {
        let number = BoxedUint::from_be_hex(self.prime(), self.bits()).into_option();
        number
            .and_then(|number| Odd::new(number).into_option())
            .expect("the primes above are odd numbers of this size")
    }
}

/// One side of an agreement on a key.
pub struct Half {
    group: Group,
    exponent: BoxedUint,
    pub public: Vec<u8>,
}

/// Twice the strength of the largest group here, as RFC 3526 advises.
const EXPONENT: usize = 64;

impl Half {
    pub fn new(group: Group) -> Self {
        let bytes = random::<EXPONENT>();
        let exponent = BoxedUint::from_be_slice_truncated(bytes.as_slice(), group.bits());
        let mut half = Self {
            group,
            exponent,
            public: Vec::new(),
        };
        half.public = half.power(&BoxedUint::from(2_u8)).to_vec();
        half
    }

    fn power(&self, base: &BoxedUint) -> Secret {
        let parameters = BoxedMontyParams::new(self.group.modulus());
        let base = BoxedMontyForm::new(base.resize_unchecked(self.group.bits()), &parameters);
        let bits = u32::try_from(EXPONENT * 8).unwrap_or(u32::MAX);
        let result = base.pow_bounded_exp(&self.exponent, bits).retrieve();
        Zeroizing::new(result.to_be_bytes().into_vec())
    }

    /// The key that both sides now know. `None` for a value that would give it away.
    pub fn agree(&self, other: &[u8]) -> Option<Secret> {
        if other.len() != self.group.size() {
            return None;
        }
        let number = BoxedUint::from_be_slice(other, self.group.bits()).ok()?;
        let last = self
            .group
            .modulus()
            .get()
            .wrapping_sub(BoxedUint::one_with_precision(self.group.bits()));
        if number <= BoxedUint::one_with_precision(self.group.bits()) || number >= last {
            return None;
        }
        Some(self.power(&number))
    }
}

/// Fresh random bytes of the system.
///
/// # Panics
///
/// When the system has none: no key may ever be made then.
pub fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut_slice()).expect("the system gives random bytes");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUPS: [Group; 5] = [
        Group::Modp1024,
        Group::Modp1536,
        Group::Modp2048,
        Group::Modp3072,
        Group::Modp4096,
    ];

    #[test]
    fn both_sides_agree_on_one_key() {
        for group in GROUPS {
            let (one, other) = (Half::new(group), Half::new(group));
            assert_eq!(one.public.len(), group.size());
            let key = one.agree(&other.public).unwrap();
            assert_eq!(key, other.agree(&one.public).unwrap());
            assert_eq!(key.len(), group.size());
        }
        assert!(Group::Modp1536.weak() && !Group::Modp2048.weak());
    }

    #[test]
    fn a_half_that_gives_the_key_away_is_refused() {
        for group in GROUPS {
            let half = Half::new(group);
            let small = |last| {
                let mut value = vec![0; group.size()];
                value[group.size() - 1] = last;
                value
            };
            let modulus = group.modulus().get().to_be_bytes().into_vec();
            let mut minus_one = modulus.clone();
            minus_one[group.size() - 1] -= 1;
            for bad in [small(0), small(1), modulus, minus_one, vec![2; 3]] {
                assert!(half.agree(&bad).is_none());
            }
            assert!(half.agree(&small(2)).is_some());
        }
    }

    #[test]
    fn the_hashes_are_the_known_ones() {
        // RFC 2202 and RFC 4231, test case 2.
        let known = [
            (Hash::Sha1, [0xef, 0xfc, 0xdf, 0x6a]),
            (Hash::Sha256, [0x5b, 0xdc, 0xc1, 0x46]),
            (Hash::Sha384, [0xaf, 0x45, 0xd2, 0xe3]),
            (Hash::Sha512, [0x16, 0x4b, 0x7a, 0x7b]),
        ];
        for (hash, start) in known {
            let sum = hash.keyed(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
            assert_eq!(sum[..4], start);
            assert_eq!(sum.len(), hash.size());
            assert_eq!(hash.of(&[b"ab", b"c"]), hash.of(&[b"abc"]));
        }
    }

    #[test]
    fn blocks_have_to_be_whole() {
        for cipher in [
            Cipher::Aes128,
            Cipher::Aes192,
            Cipher::Aes256,
            Cipher::TripleDes,
        ] {
            assert!(Key::new(cipher, &random::<7>()[..]).is_none());
            let key = Key::new(cipher, &random::<32>()[..cipher.key()]).unwrap();
            let start = vec![0; cipher.block()];
            assert!(!key.encrypt(&start, &mut [0; 17]));
            assert!(!key.encrypt(&[0; 3], &mut [0; 16]));
            assert!(!key.decrypt(&start, &mut [0; 17]));
            let mut data = [9; 32];
            assert!(key.encrypt(&start, &mut data));
            assert_ne!(data, [9; 32]);
            assert!(key.decrypt(&start, &mut data));
            assert_eq!(data, [9; 32]);
        }
    }
}
