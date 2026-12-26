#![forbid(unsafe_code)]

//! Pinned cryptographic wrappers. ML-DSA is feature-gated as validator-only;
//! the wallet depends on this crate with only the `wallet` feature.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha512;

pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1_568;
pub const ML_KEM_1024_PRIVATE_KEY_LEN: usize = 3_168;
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;
pub const ML_KEM_1024_SHARED_SECRET_LEN: usize = 32;
pub const ML_KEM_1024_KEYGEN_SEED_LEN: usize = 64;
pub const ML_KEM_1024_ENCAPS_SEED_LEN: usize = 32;

pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
pub const ML_DSA_87_PRIVATE_KEY_LEN: usize = 4_896;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
pub const ML_DSA_87_KEYGEN_SEED_LEN: usize = 32;
pub const ML_DSA_87_SIGNING_RANDOMNESS_LEN: usize = 32;

pub const AES_256_KEY_LEN: usize = 32;
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    InvalidPublicKey,
    InvalidPrivateKey,
    InvalidCiphertext,
    Authentication,
    InvalidKeyLength,
    InvalidNonceLength,
    HkdfOutputTooLarge,
    OsRandom,
    SigningRejected,
    ContextTooLong,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CryptoError {}

/// Fill a caller-owned array from the OS CSPRNG without printing its content.
pub fn os_random<const N: usize>() -> Result<[u8; N], CryptoError> {
    #[cfg(feature = "wallet")]
    {
        let mut out = [0u8; N];
        getrandom::fill(&mut out).map_err(|_| CryptoError::OsRandom)?;
        Ok(out)
    }
    #[cfg(not(feature = "wallet"))]
    {
        Err(CryptoError::OsRandom)
    }
}

pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    use sha2::Digest;
    let mut h = Sha512::new();
    for part in parts {
        h.update(part);
    }
    let out = h.finalize();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    let mut mac: Hmac<Sha512> =
        Hmac::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;
    mac.update(message);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    Ok(result)
}

/// HKDF-SHA-512 extract/expand. Salt is required by the Gram note protocol.
#[cfg(feature = "wallet")]
pub fn hkdf_sha512(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    let hk = hkdf::Hkdf::<Sha512>::new(Some(salt), input_key_material);
    hk.expand(info, output)
        .map_err(|_| CryptoError::HkdfOutputTooLarge)
}

#[cfg(feature = "wallet")]
pub fn aes256_gcm_encrypt(
    key: &[u8; AES_256_KEY_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let nonce = aes_gcm::Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(feature = "wallet")]
pub fn aes256_gcm_decrypt(
    key: &[u8; AES_256_KEY_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let nonce = aes_gcm::Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(feature = "wallet")]
pub mod ml_kem {
    use super::*;
    use libcrux_ml_kem::mlkem1024;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    #[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
    pub struct MlKemKeyPair {
        pub encapsulation_key: [u8; ML_KEM_1024_PUBLIC_KEY_LEN],
        pub decapsulation_key: [u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    }

    impl fmt::Debug for MlKemKeyPair {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MlKemKeyPair")
                .field("encapsulation_key", &self.encapsulation_key)
                .field("decapsulation_key", &"<redacted>")
                .finish()
        }
    }

    pub fn generate_key_pair(
        seed: &[u8; ML_KEM_1024_KEYGEN_SEED_LEN],
    ) -> MlKemKeyPair {
        let pair = mlkem1024::generate_key_pair(*seed);
        MlKemKeyPair {
            encapsulation_key: *pair.public_key().as_slice(),
            decapsulation_key: *pair.private_key().as_slice(),
        }
    }

    pub fn encapsulate(
        encapsulation_key: &[u8; ML_KEM_1024_PUBLIC_KEY_LEN],
        randomness: &[u8; ML_KEM_1024_ENCAPS_SEED_LEN],
    ) -> Result<([u8; ML_KEM_1024_CIPHERTEXT_LEN], [u8; 32]), CryptoError> {
        let key = mlkem1024::MlKem1024PublicKey::from(*encapsulation_key);
        if !mlkem1024::validate_public_key(&key) {
            return Err(CryptoError::InvalidPublicKey);
        }
        let (ciphertext, shared_secret) = mlkem1024::encapsulate(&key, *randomness);
        Ok((
            *ciphertext.as_slice(),
            shared_secret,
        ))
    }

    pub fn decapsulate(
        decapsulation_key: &[u8; ML_KEM_1024_PRIVATE_KEY_LEN],
        ciphertext: &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    ) -> Result<[u8; 32], CryptoError> {
        let key = mlkem1024::MlKem1024PrivateKey::from(*decapsulation_key);
        let ct = mlkem1024::MlKem1024Ciphertext::from(*ciphertext);
        if !mlkem1024::validate_private_key(&key, &ct) {
            return Err(CryptoError::InvalidCiphertext);
        }
        Ok(mlkem1024::decapsulate(&key, &ct))
    }
}

#[cfg(feature = "ml-dsa")]
pub mod ml_dsa_validator_only {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_87;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    #[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
    pub struct MlDsaKeyPair {
        pub verification_key: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
        pub signing_key: [u8; ML_DSA_87_PRIVATE_KEY_LEN],
    }

    impl fmt::Debug for MlDsaKeyPair {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MlDsaKeyPair")
                .field("verification_key", &self.verification_key)
                .field("signing_key", &"<redacted>")
                .finish()
        }
    }

    pub fn generate_key_pair(seed: &[u8; ML_DSA_87_KEYGEN_SEED_LEN]) -> MlDsaKeyPair {
        let pair = ml_dsa_87::generate_key_pair(*seed);
        MlDsaKeyPair {
            verification_key: *pair.verification_key.as_ref(),
            signing_key: *pair.signing_key.as_ref(),
        }
    }

    pub fn sign(
        signing_key: &[u8; ML_DSA_87_PRIVATE_KEY_LEN],
        message: &[u8],
        context: &[u8],
        randomness: &[u8; ML_DSA_87_SIGNING_RANDOMNESS_LEN],
    ) -> Result<[u8; ML_DSA_87_SIGNATURE_LEN], CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::ContextTooLong);
        }
        let key = ml_dsa_87::MLDSA87SigningKey::new(*signing_key);
        let signature = ml_dsa_87::sign(&key, message, context, *randomness)
            .map_err(|_| CryptoError::SigningRejected)?;
        Ok(*signature.as_ref())
    }

    pub fn verify(
        verification_key: &[u8; ML_DSA_87_PUBLIC_KEY_LEN],
        message: &[u8],
        context: &[u8],
        signature: &[u8; ML_DSA_87_SIGNATURE_LEN],
    ) -> bool {
        if context.len() > 255 {
            return false;
        }
        let key = ml_dsa_87::MLDSA87VerificationKey::new(*verification_key);
        let sig = ml_dsa_87::MLDSA87Signature::new(*signature);
        ml_dsa_87::verify(&key, message, context, &sig).is_ok()
    }
}

#[cfg(all(test, feature = "wallet", feature = "ml-dsa"))]
mod fips_kats {
    use super::*;
    use serde_json::Value;

    const KATS: &str = include_str!("../../../spec/kats/phase3_official_kats.json");

    fn bytes<const N: usize>(value: &Value, field: &str) -> [u8; N] {
        let decoded = hex::decode(value[field].as_str().expect("hex string"))
            .expect("valid official hex");
        decoded.try_into().unwrap_or_else(|v: Vec<u8>| {
            panic!("{field}: expected {N} bytes, got {}", v.len())
        })
    }

    fn variable(value: &Value, field: &str) -> Vec<u8> {
        hex::decode(value[field].as_str().expect("hex string")).expect("valid official hex")
    }

    #[test]
    fn official_acvp_ml_kem_1024_keygen_encapsulate_decapsulate() {
        let all: Value = serde_json::from_str(KATS).expect("official KAT subset parses");
        let kem = &all["ml_kem_1024"];
        let kg = &kem["keygen_aft"];
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&bytes::<32>(kg, "d"));
        seed[32..].copy_from_slice(&bytes::<32>(kg, "z"));
        let pair = ml_kem::generate_key_pair(&seed);
        assert_eq!(pair.encapsulation_key, bytes::<1568>(kg, "ek"));
        assert_eq!(pair.decapsulation_key, bytes::<3168>(kg, "dk"));

        let encaps = &kem["encapsulation_aft"];
        let (ct, ss) = ml_kem::encapsulate(
            &bytes::<1568>(encaps, "ek"),
            &bytes::<32>(encaps, "m"),
        )
        .unwrap();
        assert_eq!(ct, bytes::<1568>(encaps, "c"));
        assert_eq!(ss, bytes::<32>(encaps, "k"));

        let decap = &kem["decapsulation_aft"];
        assert_eq!(
            ml_kem::decapsulate(
                &bytes::<3168>(decap, "dk"),
                &bytes::<1568>(decap, "c")
            )
            .unwrap(),
            bytes::<32>(decap, "k")
        );
    }

    #[test]
    fn official_acvp_ml_dsa_87_keygen_siggen_sigver() {
        let all: Value = serde_json::from_str(KATS).expect("official KAT subset parses");
        let dsa = &all["ml_dsa_87"];
        let kg = &dsa["keygen_aft"];
        let pair = ml_dsa_validator_only::generate_key_pair(&bytes::<32>(kg, "seed"));
        assert_eq!(pair.verification_key, bytes::<2592>(kg, "pk"));
        assert_eq!(pair.signing_key, bytes::<4896>(kg, "sk"));

        let sg = &dsa["siggen_external_pure_deterministic"];
        let signature = ml_dsa_validator_only::sign(
            &bytes::<4896>(sg, "sk"),
            &variable(sg, "message"),
            &variable(sg, "context"),
            &[0u8; 32],
        )
        .unwrap();
        assert_eq!(signature, bytes::<4627>(sg, "signature"));

        let positive = &dsa["sigver_external_pure_positive"];
        assert!(ml_dsa_validator_only::verify(
            &bytes::<2592>(positive, "pk"),
            &variable(positive, "message"),
            &variable(positive, "context"),
            &bytes::<4627>(positive, "signature"),
        ));
        let negative = &dsa["sigver_negative"];
        assert!(!ml_dsa_validator_only::verify(
            &bytes::<2592>(negative, "pk"),
            &variable(negative, "message"),
            &variable(negative, "context"),
            &bytes::<4627>(negative, "signature"),
        ));
    }
}

#[cfg(all(test, feature = "wallet", feature = "ml-dsa"))]
mod secret_hygiene {
    use super::*;
    use zeroize::Zeroize;

    fn assert_zeroize<T: zeroize::Zeroize>() {}
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    #[test]
    fn key_pairs_redact_debug_and_implement_zeroization() {
        assert_zeroize::<ml_kem::MlKemKeyPair>();
        assert_zeroize_on_drop::<ml_kem::MlKemKeyPair>();
        assert_zeroize::<ml_dsa_validator_only::MlDsaKeyPair>();
        assert_zeroize_on_drop::<ml_dsa_validator_only::MlDsaKeyPair>();

        let kem = ml_kem::generate_key_pair(&[0x31; ML_KEM_1024_KEYGEN_SEED_LEN]);
        let rendered = format!("{kem:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&format!("{:?}", kem.decapsulation_key)));
        assert_ne!(kem.decapsulation_key, [0u8; ML_KEM_1024_PRIVATE_KEY_LEN]);
        let mut kem_copy = kem.clone();
        let decapsulation_key = kem_copy.decapsulation_key;
        assert_ne!(decapsulation_key, [0u8; ML_KEM_1024_PRIVATE_KEY_LEN]);
        kem_copy.zeroize();
        assert!(kem_copy.decapsulation_key.iter().all(|byte| *byte == 0));

        let dsa = ml_dsa_validator_only::generate_key_pair(&[0x42; ML_DSA_87_KEYGEN_SEED_LEN]);
        let rendered = format!("{dsa:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&format!("{:?}", dsa.signing_key)));
        assert_ne!(dsa.signing_key, [0u8; ML_DSA_87_PRIVATE_KEY_LEN]);
        let mut dsa_copy = dsa.clone();
        let signing_key = dsa_copy.signing_key;
        assert_ne!(signing_key, [0u8; ML_DSA_87_PRIVATE_KEY_LEN]);
        dsa_copy.zeroize();
        assert!(dsa_copy.signing_key.iter().all(|byte| *byte == 0));
    }
}
