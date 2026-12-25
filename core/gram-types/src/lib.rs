#![forbid(unsafe_code)]

//! Backend-free protocol constants, domain tags and the pre-state chain ID.

use gram_codec::Encoder;
use sha2::{Digest, Sha512};

pub type Hash = [u8; 64];
pub type Scalar = [u8; 32];

pub const PROTOCOL_VERSION: u32 = 0;
pub const TRANSACTION_VERSION: u8 = 0;
pub const ACCOUNT_ABI_VERSION: u8 = 0;
pub const TREE_DEPTH: usize = 32;
pub const TREE_CAPACITY: u64 = 1u64 << TREE_DEPTH;
pub const ANCHOR_WINDOW: u64 = 2_000;
pub const MIN_FEE: u64 = 1;
pub const MAX_FEE: u64 = u32::MAX as u64;
pub const CIPHERTEXT_LEN: usize = 1_852;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
pub const VALIDATOR_ID_LEN: usize = 64;
pub const STATEMENT_DOMAIN: &[u8] = b"gram/v0/statement";
/// Includes the fixed domain tag and NUL separator.
pub const STATEMENT_LEN: usize = 547;

pub const DOMAIN_CHAIN_ID: &str = "gram/v0/chainid";
pub const DOMAIN_VALIDATOR_ID: &str = "gram/v0/validator-id";
pub const DOMAIN_SPEND: &str = "gram/v0/spend";
pub const DOMAIN_NFPK: &str = "gram/v0/nfpk";
pub const DOMAIN_EK: &str = "gram/v0/ek";
pub const DOMAIN_ADDRESS: &str = "gram/v0/address";
pub const DOMAIN_NOTE: &str = "gram/v0/note";
pub const DOMAIN_EMPTY_LEAF: &str = "gram/v0/empty-leaf";
pub const DOMAIN_LEAF: &str = "gram/v0/leaf";
pub const DOMAIN_NODE: &str = "gram/v0/node";
pub const DOMAIN_NF: &str = "gram/v0/nf";
pub const DOMAIN_CT: &str = "gram/v0/ct";
pub const DOMAIN_TXID: &str = "gram/v0/txid";
pub const DOMAIN_STATE_ROOT: &str = "gram/v0/state-root";

/// `SHA-512(ASCII(tag) || 0x00 || parts...)`.
pub fn hash_tagged(tag: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha512::new();
    h.update(tag.as_bytes());
    h.update([0u8]);
    for part in parts {
        h.update(part);
    }
    let digest = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Validator identity used in the chain-ID preimage. The raw ML-DSA-87 key is
/// never a 32-byte application digest or an on-chain g field.
pub fn validator_id(raw_public_key: &[u8; ML_DSA_87_PUBLIC_KEY_LEN]) -> Hash {
    hash_tagged(DOMAIN_VALIDATOR_ID, &[raw_public_key])
}

/// Pre-state chain ID. The validator entries in the encoded preimage are
/// 64-byte SHA-512 validator IDs derived from raw 2,592-byte ML-DSA-87
/// public keys. No note, address, commitment, empty tree leaf or genesis
/// block hash enters here.
pub fn derive_chain_id(
    protocol_version: u32,
    network_label: &[u8],
    genesis_validator_pubkeys: &[[u8; ML_DSA_87_PUBLIC_KEY_LEN]],
    genesis_nonce: u64,
) -> Hash {
    let mut e = Encoder::new();
    e.put_u32(protocol_version);
    e.put_bytes(network_label);
    let count = u32::try_from(genesis_validator_pubkeys.len()).expect("validator count fits u32");
    e.put_u32(count);
    for key in genesis_validator_pubkeys {
        e.put_fixed(&validator_id(key));
    }
    e.put_u64(genesis_nonce);
    let encoded = e.finish();
    hash_tagged(DOMAIN_CHAIN_ID, &[&encoded])
}

/// Branch-free equality for public hashes (used by the relation and tests).
pub fn ct_eq(a: &Hash, b: &Hash) -> bool {
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_id_is_domain_separated_and_pre_state_only() {
        let keys = [[7u8; ML_DSA_87_PUBLIC_KEY_LEN]; 4];
        let a = derive_chain_id(0, b"gram-test", &keys, 99);
        let b = derive_chain_id(0, b"gram-test", &keys, 99);
        let c = derive_chain_id(0, b"gram-test", &keys, 100);
        let d = derive_chain_id(0, b"gram-tests", &keys, 99);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a, hash_tagged(DOMAIN_CHAIN_ID, &[&{
            let mut e = Encoder::new();
            e.put_u32(0);
            e.put_bytes(b"gram-test");
            e.put_u32(4);
            for key in keys {
                e.put_fixed(&validator_id(&key));
            }
            e.put_u64(99);
            e.finish()
        }]));
    }

    #[test]
    fn statement_domain_framing_is_the_exact_v0_byte_layout() {
        let body = 64 + 1 + 64 + 8 + 8 + 128 + 256;
        assert_eq!(STATEMENT_DOMAIN.len() + 1 + body, STATEMENT_LEN);
    }
}
