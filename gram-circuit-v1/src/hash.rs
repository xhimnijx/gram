//! Outer SHA-512 hashing and the outer SHA-512 Fiat-Shamir challenger.
//!
//! The outer hash is pure-Rust SHA-512 (`sha2`). Both the Fiat-Shamir sponge
//! and every Merkle/FRI digest use the full 64-byte SHA-512 output. A digest
//! is `[u64; 8]`: 512 bits, ~256-bit classical collision resistance and
//! ~170-bit BHT quantum collision capacity. Domain separation is applied
//! before the message.
//!
//! This module also carries the domain separation prefixes used by the
//! in-circuit Poseidon1 sponge (see `native.rs`).

use p3_challenger::{CanObserve, HashChallenger, SerializingChallenger32};
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_symmetric::CryptographicHasher;
use sha2::{Digest, Sha512};

pub type Challenge = BinomialExtensionField<KoalaBear, 4>;

/// Number of `u64` words in every outer Merkle digest (8 * 8 = 64 bytes).
pub const DIGEST_ELEMS: usize = 8;

pub const DOMAIN_VAL_LEAF: &[u8] = b"gram/pool-v1/outer/sha512/val-leaf";
pub const DOMAIN_CHALLENGE_LEAF: &[u8] = b"gram/pool-v1/outer/sha512/challenge-leaf";
pub const DOMAIN_COMPRESS: &[u8] = b"gram/pool-v1/outer/sha512/compress";
pub const DOMAIN_BYTES: &[u8] = b"gram/pool-v1/outer/sha512/bytes";
pub const DOMAIN_CHALLENGER: &[u8] = b"gram/pool-v1/challenger/sha512";
pub const DOMAIN_STATEMENT: &[u8] = b"gram/pool-v1/statement";

#[inline]
fn sha512_words(domain: &[u8], message: &[u8]) -> [u64; DIGEST_ELEMS] {
    let mut hasher = Sha512::new();
    hasher.update(domain);
    hasher.update(message);
    let digest: [u8; 64] = hasher.finalize().into();
    let mut out = [0u64; DIGEST_ELEMS];
    for (i, word) in out.iter_mut().enumerate() {
        *word = u64::from_le_bytes(digest[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

/// Pure-Rust SHA-512 hasher implementing every encoding the outer PCS needs:
/// byte streams (Fiat-Shamir), KoalaBear rows (trace/quotient leaves),
/// quartic-extension rows (FRI folding leaves), and u64 digest words
/// (Merkle node compression).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha512Hash;

impl CryptographicHasher<u8, [u8; 64]> for Sha512Hash {
    fn hash_iter<I>(&self, input: I) -> [u8; 64]
    where
        I: IntoIterator<Item = u8>,
    {
        let mut hasher = Sha512::new();
        hasher.update(DOMAIN_BYTES);
        let mut buf = [0u8; 4096];
        let mut len = 0usize;
        for byte in input {
            buf[len] = byte;
            len += 1;
            if len == buf.len() {
                hasher.update(buf);
                len = 0;
            }
        }
        hasher.update(&buf[..len]);
        hasher.finalize().into()
    }
}

impl CryptographicHasher<KoalaBear, [u64; DIGEST_ELEMS]> for Sha512Hash {
    fn hash_iter<I>(&self, input: I) -> [u64; DIGEST_ELEMS]
    where
        I: IntoIterator<Item = KoalaBear>,
    {
        let mut message = Vec::new();
        for value in input {
            message.extend_from_slice(&value.as_canonical_u32().to_le_bytes());
        }
        sha512_words(DOMAIN_VAL_LEAF, &message)
    }
}

impl CryptographicHasher<Challenge, [u64; DIGEST_ELEMS]> for Sha512Hash {
    fn hash_iter<I>(&self, input: I) -> [u64; DIGEST_ELEMS]
    where
        I: IntoIterator<Item = Challenge>,
    {
        let mut message = Vec::new();
        for value in input {
            for c in <Challenge as BasedVectorSpace<KoalaBear>>::as_basis_coefficients_slice(&value) {
                message.extend_from_slice(&c.as_canonical_u32().to_le_bytes());
            }
        }
        sha512_words(DOMAIN_CHALLENGE_LEAF, &message)
    }
}

impl CryptographicHasher<u64, [u64; DIGEST_ELEMS]> for Sha512Hash {
    fn hash_iter<I>(&self, input: I) -> [u64; DIGEST_ELEMS]
    where
        I: IntoIterator<Item = u64>,
    {
        let mut message = Vec::new();
        for word in input {
            message.extend_from_slice(&word.to_le_bytes());
        }
        sha512_words(DOMAIN_COMPRESS, &message)
    }
}

/// Production Fiat-Shamir challenger: SHA-512 based, absorbing canonical
/// 4-byte encodings of KoalaBear elements and 32-bit sampling from SHA-512.
pub type SpendChallenger =
    SerializingChallenger32<KoalaBear, HashChallenger<u8, Sha512Hash, 64>>;

pub fn new_challenger() -> SpendChallenger {
    SerializingChallenger32::new(HashChallenger::new(
        DOMAIN_CHALLENGER.to_vec(),
        Sha512Hash,
    ))
}

/// Initialise a challenger whose sponge input already holds the protocol
/// domain and the exact canonical statement bytes. These bytes are part of
/// the SHA-512 input buffer before the STARK seeds its transcript, so every
/// challenge and proof commitment is bound to the statement.
pub fn new_statement_challenger(statement_bytes: &[u8]) -> SpendChallenger {
    let mut inner = HashChallenger::<u8, Sha512Hash, 64>::new(
        DOMAIN_CHALLENGER.to_vec(),
        Sha512Hash,
    );
    inner.observe_slice(DOMAIN_STATEMENT);
    inner.observe_slice(statement_bytes);
    SerializingChallenger32::new(inner)
}
