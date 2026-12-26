#![forbid(unsafe_code)]

//! Phase 3 wallet primitives: HKDF key derivation, hidden addresses,
//! non-circular note encryption, constant-time trial scanning, explicit view
//! keys and fresh dummy construction. No proving backend or network code.

pub mod pow;

pub use pow::{
    Checkpoint, DropReason, ExitRecord, NormalOutput, NoteOrigin, NoteStatus, PendingOutgoing,
    PendingStatus, PowWallet, PowWalletError, ReorgInfo, ScanOutcome, ScannedHeight, SpendWitness,
    TxProveRequest, TxProver, TxWitnessInput, WalletBalances, WalletEvent, WalletNote,
};

use std::fmt;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use gram_crypto::ml_kem::{
    self, MlKemKeyPair,
};
use gram_crypto::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, hkdf_sha512, os_random, CryptoError,
    AES_256_KEY_LEN, AES_GCM_NONCE_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_KEYGEN_SEED_LEN, ML_KEM_1024_PRIVATE_KEY_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
    ML_KEM_1024_SHARED_SECRET_LEN,
};
use gram_note::{
    address_from_ak, h_ek, h_nfpk, h_spend, nullifier, note_commitment, DummyNote,
};
use gram_tx::{h_ct, Ciphertext};
use gram_types::{hash_tagged, Hash};

pub const PLAINTEXT_LEN: usize = 256;
pub const NOTE_VERSION: u8 = 0;
pub const NOTE_ASSET: u16 = 0;
pub const CIPHERTEXT_LEN: usize = ML_KEM_1024_CIPHERTEXT_LEN + AES_GCM_NONCE_LEN + PLAINTEXT_LEN + 16;
pub const DOMAIN_CT_PRE: &str = "gram/v0/ct-pre";
pub const INFO_NOTE_KEY: &[u8] = b"gram/v0/note-key";
pub const INFO_SK_SPEND: &[u8] = b"gram/v0/wallet/sk-spend";
pub const INFO_NK: &[u8] = b"gram/v0/wallet/nk";
pub const INFO_KEM_SEED: &[u8] = b"gram/v0/wallet/kem-seed";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletError {
    Random,
    Crypto(CryptoError),
    InvalidAddressBundle,
    InvalidCiphertextLength,
    InvalidPlaintext,
    NotMine,
    AddressMismatch,
    CommitmentMismatch,
    AddressNotFound,
    AddressIndexOutOfRange,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WalletError {}

impl From<CryptoError> for WalletError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ScanKey {
    pub decapsulation_key: [u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    pub encapsulation_key: [u8; ML_KEM_1024_PUBLIC_KEY_LEN],
    pub h_ek: Hash,
}

impl fmt::Debug for ScanKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanKey")
            .field("decapsulation_key", &"<redacted>")
            .field("encapsulation_key", &self.encapsulation_key)
            .field("h_ek", &self.h_ek)
            .finish()
    }
}

impl ScanKey {
    pub fn derive(g: &Hash, seed: &[u8; 32], account: u32) -> Result<Self, WalletError> {
        let mut info = Vec::with_capacity(INFO_KEM_SEED.len() + 64 + 4);
        info.extend_from_slice(INFO_KEM_SEED);
        info.extend_from_slice(g);
        info.extend_from_slice(&account.to_le_bytes());
        let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_KEYGEN_SEED_LEN]);
        hkdf_sha512(seed, g, &info, &mut kem_seed[..])?;
        let pair = ml_kem::generate_key_pair(&kem_seed);
        Ok(Self::from_key_pair(g, pair))
    }

    fn from_key_pair(g: &Hash, pair: MlKemKeyPair) -> Self {
        let decapsulation_key = pair.decapsulation_key;
        let encapsulation_key = pair.encapsulation_key;
        Self {
            decapsulation_key,
            encapsulation_key,
            h_ek: h_ek(g, &encapsulation_key),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AddressKeys {
    pub sk_spend: [u8; 32],
    pub nk: [u8; 32],
    pub ak: Hash,
    pub nfpk: Hash,
    pub address: Hash,
}

impl fmt::Debug for AddressKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressKeys")
            .field("sk_spend", &"<redacted>")
            .field("nk", &"<redacted>")
            .field("ak", &self.ak)
            .field("nfpk", &self.nfpk)
            .field("address", &self.address)
            .finish()
    }
}

impl AddressKeys {
    pub fn derive(
        g: &Hash,
        seed: &[u8; 32],
        account: u32,
        address_index: u32,
        h_ek: &Hash,
    ) -> Result<Self, WalletError> {
        let sk = Zeroizing::new(derive_wallet_scalar(
            seed,
            g,
            INFO_SK_SPEND,
            account,
            address_index,
        )?);
        let nk = Zeroizing::new(derive_wallet_scalar(
            seed,
            g,
            INFO_NK,
            account,
            address_index,
        )?);
        let ak = h_spend(g, &sk);
        let nfpk = h_nfpk(g, &nk);
        let address = address_from_ak(g, &ak, &nfpk, h_ek);
        Ok(Self {
            sk_spend: *sk,
            nk: *nk,
            ak,
            nfpk,
            address,
        })
    }
}

fn derive_wallet_scalar(
    seed: &[u8; 32],
    g: &Hash,
    label: &[u8],
    account: u32,
    address_index: u32,
) -> Result<[u8; 32], WalletError> {
    let mut info = Vec::with_capacity(label.len() + 64 + 8);
    info.extend_from_slice(label);
    info.extend_from_slice(g);
    info.extend_from_slice(&account.to_le_bytes());
    info.extend_from_slice(&address_index.to_le_bytes());
    let mut out = [0u8; 32];
    hkdf_sha512(seed, g, &info, &mut out)?;
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBundle {
    pub ak: Hash,
    pub nfpk: Hash,
    pub h_ek: Hash,
    pub ek_kem: [u8; ML_KEM_1024_PUBLIC_KEY_LEN],
    pub address: Hash,
}

impl AddressBundle {
    pub fn validate(&self, g: &Hash) -> Result<(), WalletError> {
        if self.address != address_from_ak(g, &self.ak, &self.nfpk, &self.h_ek) {
            return Err(WalletError::InvalidAddressBundle);
        }
        if self.h_ek != h_ek(g, &self.ek_kem) {
            return Err(WalletError::InvalidAddressBundle);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct WalletKeys {
    pub g: Hash,
    pub account: u32,
    pub scan: ScanKey,
    pub addresses: Vec<AddressKeys>,
}

impl fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKeys")
            .field("g", &self.g)
            .field("account", &self.account)
            .field("scan", &self.scan)
            .field("addresses", &self.addresses)
            .finish()
    }
}

struct ScanCandidate {
    scanned: ScannedNote,
    accepted: Choice,
    #[cfg(test)]
    diagnostic: Option<WalletError>,
}

impl WalletKeys {
    pub fn from_seed(
        g: Hash,
        seed: &[u8; 32],
        account: u32,
        address_count: u32,
    ) -> Result<Self, WalletError> {
        let scan = ScanKey::derive(&g, seed, account)?;
        let mut addresses = Vec::with_capacity(address_count as usize);
        for index in 0..address_count {
            addresses.push(AddressKeys::derive(
                &g,
                seed,
                account,
                index,
                &scan.h_ek,
            )?);
        }
        Ok(Self {
            g,
            account,
            scan,
            addresses,
        })
    }

    pub fn bundle(&self, index: u32) -> Result<AddressBundle, WalletError> {
        let address = self
            .addresses
            .get(index as usize)
            .ok_or(WalletError::AddressIndexOutOfRange)?;
        Ok(AddressBundle {
            ak: address.ak,
            nfpk: address.nfpk,
            h_ek: self.scan.h_ek,
            ek_kem: self.scan.encapsulation_key,
            address: address.address,
        })
    }

    /// One trial decapsulation/KDF/AEAD attempt per output for this scanning
    /// key. The recovered A selects among all spend addresses sharing it.
    pub fn scan(
        &self,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<ScannedNote, WalletError> {
        let candidate = self.scan_candidate(output_index, commitment, ciphertext)?;
        if bool::from(candidate.accepted) {
            Ok(candidate.scanned)
        } else {
            Err(WalletError::NotMine)
        }
    }

    fn scan_candidate(
        &self,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<ScanCandidate, WalletError> {
        let outcome = trial_decrypt_outcome(
            &self.g,
            NOTE_VERSION,
            output_index,
            commitment,
            ciphertext,
            &self.scan.decapsulation_key,
            &self.scan.h_ek,
        )?;
        let opened_address = outcome.note.address;
        let mut found = Choice::from(0u8);
        let mut address_index = 0u32;
        let mut selected_nk = [0u8; 32];
        // Scan the complete address set. Equality is constant-time and the
        // branchless conditional selection preserves the first match without
        // returning early on it.
        for (position, address) in self.addresses.iter().enumerate() {
            let is_match = address
                .address
                .as_slice()
                .ct_eq(opened_address.as_slice());
            let first_match = is_match & !found;
            address_index.conditional_assign(&(position as u32), first_match);
            selected_nk.conditional_assign(&address.nk, first_match);
            found |= is_match;
        }
        let nf = nullifier(&self.g, &selected_nk, commitment);
        selected_nk.zeroize();
        let accepted = outcome.accepted & found;
        #[cfg(test)]
        let diagnostic = if outcome.accepted.unwrap_u8() == 0 {
            Some(outcome.diagnostic)
        } else if found.unwrap_u8() == 0 {
            Some(WalletError::AddressNotFound)
        } else {
            None
        };
        Ok(ScanCandidate {
            scanned: ScannedNote {
                address_index,
                note: outcome.note,
                nullifier: nf,
            },
            accepted,
            #[cfg(test)]
            diagnostic,
        })
    }

    #[cfg(test)]
    fn scan_detailed(
        &self,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<ScannedNote, WalletError> {
        let candidate = self.scan_candidate(output_index, commitment, ciphertext)?;
        if bool::from(candidate.accepted) {
            Ok(candidate.scanned)
        } else {
            Err(candidate.diagnostic.unwrap_or(WalletError::NotMine))
        }
    }

    /// Explicit local view key for one address. The type has no spend secret.
    pub fn export_view_key(&self, index: u32) -> Result<ViewKey, WalletError> {
        let a = self
            .addresses
            .get(index as usize)
            .ok_or(WalletError::AddressIndexOutOfRange)?;
        Ok(ViewKey {
            ak: a.ak,
            nfpk: a.nfpk,
            h_ek: self.scan.h_ek,
            dk_kem: self.scan.decapsulation_key,
            nk: a.nk,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OpenedNote {
    pub version: u8,
    pub asset: u16,
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub commitment: Hash,
}

impl fmt::Debug for OpenedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedNote")
            .field("version", &self.version)
            .field("asset", &self.asset)
            .field("value", &"<redacted>")
            .field("address", &self.address)
            .field("rho", &"<redacted>")
            .field("rcm", &"<redacted>")
            .field("commitment", &self.commitment)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedNote {
    pub address_index: u32,
    pub note: OpenedNote,
    pub nullifier: Hash,
}

/// `(ak, nfpk, h_ek, dk_kem, nk)` exported as a value. There is deliberately
/// no `sk_spend` field and no method that can construct a spend proof.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ViewKey {
    pub ak: Hash,
    pub nfpk: Hash,
    pub h_ek: Hash,
    pub dk_kem: [u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    pub nk: [u8; 32],
}

impl fmt::Debug for ViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewKey")
            .field("ak", &self.ak)
            .field("nfpk", &self.nfpk)
            .field("h_ek", &self.h_ek)
            .field("dk_kem", &"<redacted>")
            .field("nk", &"<redacted>")
            .finish()
    }
}

struct ViewTrialCandidate {
    opened: OpenedNote,
    accepted: Choice,
    #[cfg(test)]
    diagnostic: Option<WalletError>,
}

impl ViewKey {
    pub fn address(&self, g: &Hash) -> Hash {
        address_from_ak(g, &self.ak, &self.nfpk, &self.h_ek)
    }

    pub fn trial_decrypt(
        &self,
        g: &Hash,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<OpenedNote, WalletError> {
        let candidate = self.trial_decrypt_candidate(g, output_index, commitment, ciphertext)?;
        if bool::from(candidate.accepted) {
            Ok(candidate.opened)
        } else {
            Err(WalletError::NotMine)
        }
    }

    fn trial_decrypt_candidate(
        &self,
        g: &Hash,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<ViewTrialCandidate, WalletError> {
        let outcome = trial_decrypt_outcome(
            g,
            NOTE_VERSION,
            output_index,
            commitment,
            ciphertext,
            &self.dk_kem,
            &self.h_ek,
        )?;
        let address_ok = self
            .address(g)
            .as_slice()
            .ct_eq(outcome.note.address.as_slice());
        let accepted = outcome.accepted & address_ok;
        #[cfg(test)]
        let diagnostic = if outcome.accepted.unwrap_u8() == 0 {
            Some(outcome.diagnostic)
        } else if address_ok.unwrap_u8() == 0 {
            Some(WalletError::AddressMismatch)
        } else {
            None
        };
        Ok(ViewTrialCandidate {
            opened: outcome.note,
            accepted,
            #[cfg(test)]
            diagnostic,
        })
    }

    #[cfg(test)]
    fn trial_decrypt_detailed(
        &self,
        g: &Hash,
        output_index: u8,
        commitment: &Hash,
        ciphertext: &[u8],
    ) -> Result<OpenedNote, WalletError> {
        let candidate = self.trial_decrypt_candidate(g, output_index, commitment, ciphertext)?;
        if bool::from(candidate.accepted) {
            Ok(candidate.opened)
        } else {
            Err(candidate.diagnostic.unwrap_or(WalletError::NotMine))
        }
    }

    pub fn nullifier(&self, g: &Hash, commitment: &Hash) -> Hash {
        nullifier(g, &self.nk, commitment)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    pub commitment: Hash,
    pub ciphertext: Ciphertext,
    pub ciphertext_hash: Hash,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NoteRandomness {
    pub encaps_seed: [u8; 32],
    pub nonce: [u8; AES_GCM_NONCE_LEN],
}

impl fmt::Debug for NoteRandomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteRandomness")
            .field("encaps_seed", &"<redacted>")
            .field("nonce", &self.nonce)
            .finish()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Plaintext {
    version: u8,
    asset: u16,
    value: u64,
    address: Hash,
    rho: [u8; 32],
    rcm: [u8; 32],
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plaintext")
            .field("version", &self.version)
            .field("asset", &self.asset)
            .field("value", &"<redacted>")
            .field("address", &self.address)
            .field("rho", &"<redacted>")
            .field("rcm", &"<redacted>")
            .finish()
    }
}

fn plaintext_bytes(p: &Plaintext) -> Result<[u8; PLAINTEXT_LEN], WalletError> {
    if p.version != NOTE_VERSION || p.asset != NOTE_ASSET {
        return Err(WalletError::InvalidPlaintext);
    }
    let mut out = [0u8; PLAINTEXT_LEN];
    let mut at = 0usize;
    out[at] = p.version;
    at += 1;
    out[at..at + 2].copy_from_slice(&p.asset.to_le_bytes());
    at += 2;
    out[at..at + 8].copy_from_slice(&p.value.to_le_bytes());
    at += 8;
    out[at..at + 64].copy_from_slice(&p.address);
    at += 64;
    out[at..at + 32].copy_from_slice(&p.rho);
    at += 32;
    out[at..at + 32].copy_from_slice(&p.rcm);
    at += 32;
    debug_assert_eq!(at, 139);
    debug_assert!(out[at..].iter().all(|b| *b == 0));
    Ok(out)
}

fn decode_plaintext(bytes: &[u8; PLAINTEXT_LEN]) -> (Plaintext, Choice) {
    let asset = u16::from_le_bytes([bytes[1], bytes[2]]);
    let version_ok = bytes[0].ct_eq(&NOTE_VERSION);
    let asset_ok = asset.ct_eq(&NOTE_ASSET);
    let padding_ok = bytes[139..].ct_eq(&[0u8; PLAINTEXT_LEN - 139]);
    let valid = version_ok & asset_ok & padding_ok;
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[3..11]);
    let mut address = [0u8; 64];
    address.copy_from_slice(&bytes[11..75]);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&bytes[75..107]);
    let mut rcm = [0u8; 32];
    rcm.copy_from_slice(&bytes[107..139]);
    (
        Plaintext {
            version: bytes[0],
            asset,
            value: u64::from_le_bytes(value),
            address,
            rho,
            rcm,
        },
        valid,
    )
}

/// Pre-encryption transcript. It contains no A, ciphertext body/tag or Hct.
pub fn note_transcript(
    g: &Hash,
    version: u8,
    output_index: u8,
    commitment: &Hash,
    h_ek_value: &Hash,
    ct_kem: &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
) -> Hash {
    hash_tagged(
        DOMAIN_CT_PRE,
        &[
            g,
            &[version],
            &[output_index],
            commitment,
            h_ek_value,
            ct_kem,
            nonce,
        ],
    )
}

fn note_key(
    g: &Hash,
    ss: &[u8; 32],
    transcript: &Hash,
) -> Result<Zeroizing<[u8; AES_256_KEY_LEN]>, WalletError> {
    let mut info = Vec::with_capacity(INFO_NOTE_KEY.len() + 64);
    info.extend_from_slice(INFO_NOTE_KEY);
    info.extend_from_slice(g);
    let mut key = Zeroizing::new([0u8; AES_256_KEY_LEN]);
    hkdf_sha512(ss, transcript, &info, &mut key[..])?;
    Ok(key)
}

fn encrypt_note_with_randomness(
    g: &Hash,
    output_index: u8,
    recipient: &AddressBundle,
    note: &Plaintext,
    randomness: NoteRandomness,
) -> Result<EncryptedNote, WalletError> {
    recipient.validate(g)?;
    let commitment = note_commitment(
        g,
        note.version,
        note.asset,
        note.value,
        &note.address,
        &note.rho,
        &note.rcm,
    );
    if note.address != recipient.address {
        return Err(WalletError::AddressMismatch);
    }
    let (ct_kem, ss) = ml_kem::encapsulate(&recipient.ek_kem, &randomness.encaps_seed)?;
    let ss = Zeroizing::new(ss);
    let transcript = note_transcript(
        g,
        note.version,
        output_index,
        &commitment,
        &recipient.h_ek,
        &ct_kem,
        &randomness.nonce,
    );
    let key = note_key(g, &ss, &transcript)?;
    let plaintext = Zeroizing::new(plaintext_bytes(note)?);
    let ct_aead = aes256_gcm_encrypt(&key, &randomness.nonce, &plaintext[..], &transcript)?;
    if ct_aead.len() != PLAINTEXT_LEN + 16 {
        return Err(WalletError::InvalidCiphertextLength);
    }
    let mut full = [0u8; CIPHERTEXT_LEN];
    full[..ML_KEM_1024_CIPHERTEXT_LEN].copy_from_slice(&ct_kem);
    full[ML_KEM_1024_CIPHERTEXT_LEN..ML_KEM_1024_CIPHERTEXT_LEN + 12]
        .copy_from_slice(&randomness.nonce);
    full[ML_KEM_1024_CIPHERTEXT_LEN + 12..].copy_from_slice(&ct_aead);
    let ciphertext = Ciphertext(full);
    let ciphertext_hash = h_ct(g, output_index, &ciphertext.0);
    Ok(EncryptedNote {
        commitment,
        ciphertext,
        ciphertext_hash,
    })
}

/// Production encryption path: fresh OS randomness for ML-KEM encapsulation
/// and the 96-bit nonce. No caller-supplied nonce or KEM coins are accepted.
pub fn encrypt_note(
    g: &Hash,
    output_index: u8,
    recipient: &AddressBundle,
    value: u64,
    rho: [u8; 32],
    rcm: [u8; 32],
) -> Result<EncryptedNote, WalletError> {
    let encaps_seed = os_random::<32>()?;
    let nonce = os_random::<12>()?;
    encrypt_note_with_randomness(
        g,
        output_index,
        recipient,
        &Plaintext {
            version: NOTE_VERSION,
            asset: NOTE_ASSET,
            value,
            address: recipient.address,
            rho,
            rcm,
        },
        NoteRandomness { encaps_seed, nonce },
    )
}

fn read_fixed<const N: usize>(bytes: &[u8], at: &mut usize) -> Result<[u8; N], WalletError> {
    let end = at.checked_add(N).ok_or(WalletError::InvalidCiphertextLength)?;
    if end > bytes.len() {
        return Err(WalletError::InvalidCiphertextLength);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[*at..end]);
    *at = end;
    Ok(out)
}

struct TrialOutcome {
    note: OpenedNote,
    accepted: Choice,
    #[cfg(test)]
    diagnostic: WalletError,
}

/// Trial decapsulation and authenticated decryption. After the public
/// ciphertext-length check, every failure - decapsulation, KDF, tag, malformed
/// version/asset/padding, wrong version or bad commitment - collapses to the
/// same `NotMine` result. All post-decapsulation work is completed before the
/// caller sees success or failure.
pub fn trial_decrypt(
    g: &Hash,
    expected_version: u8,
    output_index: u8,
    commitment: &Hash,
    ciphertext: &[u8],
    dk_kem: &[u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    h_ek_value: &Hash,
) -> Result<OpenedNote, WalletError> {
    let outcome = trial_decrypt_outcome(
        g,
        expected_version,
        output_index,
        commitment,
        ciphertext,
        dk_kem,
        h_ek_value,
    )?;
    if bool::from(outcome.accepted) {
        Ok(outcome.note)
    } else {
        Err(WalletError::NotMine)
    }
}

fn trial_decrypt_outcome(
    g: &Hash,
    expected_version: u8,
    output_index: u8,
    commitment: &Hash,
    ciphertext: &[u8],
    dk_kem: &[u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    h_ek_value: &Hash,
) -> Result<TrialOutcome, WalletError> {
    if ciphertext.len() != CIPHERTEXT_LEN {
        return Err(WalletError::InvalidCiphertextLength);
    }
    let mut at = 0;
    let ct_kem = read_fixed::<ML_KEM_1024_CIPHERTEXT_LEN>(ciphertext, &mut at)?;
    let nonce = read_fixed::<12>(ciphertext, &mut at)?;
    let ct_aead = &ciphertext[at..];

    let mut ss = Zeroizing::new([0u8; ML_KEM_1024_SHARED_SECRET_LEN]);
    let mut decapsulated = Choice::from(0u8);
    match ml_kem::decapsulate(dk_kem, &ct_kem) {
        Ok(shared_secret) => {
            let shared_secret = Zeroizing::new(shared_secret);
            ss.copy_from_slice(&shared_secret[..]);
            decapsulated = Choice::from(1u8);
        }
        Err(_) => {}
    }
    let transcript = note_transcript(
        g,
        expected_version,
        output_index,
        commitment,
        h_ek_value,
        &ct_kem,
        &nonce,
    );
    let mut derived = Choice::from(0u8);
    let key = match note_key(g, &ss, &transcript) {
        Ok(key) => {
            derived = Choice::from(1u8);
            key
        }
        Err(_) => Zeroizing::new([0u8; AES_256_KEY_LEN]),
    };

    let mut plaintext_bytes = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    let mut decrypted = Choice::from(0u8);
    match aes256_gcm_decrypt(&key, &nonce, ct_aead, &transcript) {
        Ok(mut plaintext) => {
            if plaintext.len() == PLAINTEXT_LEN {
                plaintext_bytes.copy_from_slice(&plaintext);
                decrypted = Choice::from(1u8);
            }
            plaintext.zeroize();
        }
        Err(_) => {}
    }

    let (p, plaintext_valid) = decode_plaintext(&plaintext_bytes);
    let version_ok = p.version.ct_eq(&expected_version);
    let recomputed = note_commitment(
        g,
        p.version,
        p.asset,
        p.value,
        &p.address,
        &p.rho,
        &p.rcm,
    );
    let commitment_ok = recomputed.as_slice().ct_eq(commitment.as_slice());
    let accepted =
        decapsulated & derived & decrypted & plaintext_valid & version_ok & commitment_ok;
    #[cfg(test)]
    let diagnostic = if decapsulated.unwrap_u8() == 0
        || derived.unwrap_u8() == 0
        || decrypted.unwrap_u8() == 0
    {
        WalletError::NotMine
    } else if plaintext_valid.unwrap_u8() == 0 || version_ok.unwrap_u8() == 0 {
        WalletError::InvalidPlaintext
    } else if commitment_ok.unwrap_u8() == 0 {
        WalletError::CommitmentMismatch
    } else {
        WalletError::NotMine
    };
    let note = OpenedNote {
        version: p.version,
        asset: p.asset,
        value: p.value,
        address: p.address,
        rho: p.rho,
        rcm: p.rcm,
        commitment: recomputed,
    };
    Ok(TrialOutcome {
        note,
        accepted,
        #[cfg(test)]
        diagnostic,
    })
}

#[cfg(test)]
fn trial_decrypt_detailed(
    g: &Hash,
    expected_version: u8,
    output_index: u8,
    commitment: &Hash,
    ciphertext: &[u8],
    dk_kem: &[u8; ML_KEM_1024_PRIVATE_KEY_LEN],
    h_ek_value: &Hash,
) -> Result<OpenedNote, WalletError> {
    let outcome = trial_decrypt_outcome(
        g,
        expected_version,
        output_index,
        commitment,
        ciphertext,
        dk_kem,
        h_ek_value,
    )?;
    if bool::from(outcome.accepted) {
        Ok(outcome.note)
    } else {
        Err(outcome.diagnostic)
    }
}

/// Fresh zero-value dummy input. All secrets and all marking values use OS
/// randomness; the dummy commitment is not inserted into the note tree.
pub fn fresh_dummy_input(g: &Hash) -> Result<DummyNote, WalletError> {
    let seed = Zeroizing::new(os_random::<32>()?);
    let scan = ScanKey::derive(g, &seed, u32::MAX)?;
    let sk_spend = Zeroizing::new(os_random::<32>()?);
    let nk = Zeroizing::new(os_random::<32>()?);
    let rho = Zeroizing::new(os_random::<32>()?);
    let rcm = Zeroizing::new(os_random::<32>()?);
    Ok(gram_note::dummy_input(
        g,
        *sk_spend,
        *nk,
        scan.h_ek,
        *rho,
        *rcm,
    ))
}

/// Fresh zero-value dummy output to a throwaway hidden address. A full valid
/// ML-KEM-1024 + AES-256-GCM ciphertext is produced; the throwaway secrets are
/// discarded, so the zero-value output is indistinguishable but unspendable.
pub fn fresh_dummy_output(
    g: &Hash,
    output_index: u8,
) -> Result<EncryptedNote, WalletError> {
    let seed = Zeroizing::new(os_random::<32>()?);
    let wallet = WalletKeys::from_seed(*g, &seed, u32::MAX - 1, 1)?;
    let bundle = wallet.bundle(0)?;
    let rho = Zeroizing::new(os_random::<32>()?);
    let rcm = Zeroizing::new(os_random::<32>()?);
    encrypt_note(g, output_index, &bundle, 0, *rho, *rcm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> Hash {
        hash_tagged("gram/test/wallet-genesis", &[b"phase3"])
    }

    fn wallet(seed_byte: u8, addresses: u32) -> WalletKeys {
        WalletKeys::from_seed(g(), &[seed_byte; 32], 0, addresses).unwrap()
    }

    fn authenticated_wire(
        recipient: &AddressBundle,
        output_index: u8,
        transcript_commitment: &Hash,
        plaintext: &[u8; PLAINTEXT_LEN],
        nonce: [u8; AES_GCM_NONCE_LEN],
        encaps_seed: [u8; 32],
    ) -> [u8; CIPHERTEXT_LEN] {
        authenticated_wire_with_version(
            recipient,
            0,
            output_index,
            transcript_commitment,
            plaintext,
            nonce,
            encaps_seed,
        )
    }

    fn authenticated_wire_with_version(
        recipient: &AddressBundle,
        transcript_version: u8,
        output_index: u8,
        transcript_commitment: &Hash,
        plaintext: &[u8; PLAINTEXT_LEN],
        nonce: [u8; AES_GCM_NONCE_LEN],
        encaps_seed: [u8; 32],
    ) -> [u8; CIPHERTEXT_LEN] {
        let (ct_kem, shared_secret) =
            ml_kem::encapsulate(&recipient.ek_kem, &encaps_seed).unwrap();
        let shared_secret = Zeroizing::new(shared_secret);
        let transcript = note_transcript(
            &g(),
            transcript_version,
            output_index,
            transcript_commitment,
            &recipient.h_ek,
            &ct_kem,
            &nonce,
        );
        let key = note_key(&g(), &shared_secret, &transcript).unwrap();
        let ct_aead = aes256_gcm_encrypt(&key, &nonce, plaintext, &transcript).unwrap();
        let mut wire = [0u8; CIPHERTEXT_LEN];
        wire[..ML_KEM_1024_CIPHERTEXT_LEN].copy_from_slice(&ct_kem);
        wire[ML_KEM_1024_CIPHERTEXT_LEN..ML_KEM_1024_CIPHERTEXT_LEN + AES_GCM_NONCE_LEN]
            .copy_from_slice(&nonce);
        wire[ML_KEM_1024_CIPHERTEXT_LEN + AES_GCM_NONCE_LEN..].copy_from_slice(&ct_aead);
        wire
    }

    #[test]
    fn hkdf_key_derivation_is_deterministic_and_domain_separated() {
        let a = wallet(1, 4);
        let b = wallet(1, 4);
        let c = wallet(2, 4);
        assert_eq!(a.addresses, b.addresses);
        assert_eq!(a.scan, b.scan);
        assert_ne!(a.scan.decapsulation_key, c.scan.decapsulation_key);
        assert_ne!(a.addresses[0].sk_spend, a.addresses[1].sk_spend);
        assert_ne!(a.addresses[0].nk, a.addresses[1].nk);
        assert_eq!(a.addresses[0].address, a.bundle(0).unwrap().address);
        assert_eq!(a.scan.h_ek, h_ek(&g(), &a.scan.encapsulation_key));
        assert_eq!(
            a.addresses[0].address,
            address_from_ak(&g(), &a.addresses[0].ak, &a.addresses[0].nfpk, &a.scan.h_ek)
        );
    }

    #[test]
    fn encryption_roundtrip_scanning_and_shared_scanning_key() {
        let w = wallet(3, 8);
        let recipient = w.bundle(5).unwrap();
        let rho = [4u8; 32];
        let rcm = [5u8; 32];
        let encrypted = encrypt_note(&g(), 1, &recipient, 12345, rho, rcm).unwrap();
        assert_eq!(encrypted.ciphertext.0.len(), CIPHERTEXT_LEN);
        assert_eq!(encrypted.ciphertext_hash, h_ct(&g(), 1, &encrypted.ciphertext.0));
        let scanned = w.scan(1, &encrypted.commitment, &encrypted.ciphertext.0).unwrap();
        assert_eq!(scanned.address_index, 5);
        assert_eq!(scanned.note.value, 12345);
        assert_eq!(scanned.note.address, recipient.address);
        assert_eq!(
            scanned.nullifier,
            nullifier(&g(), &w.addresses[5].nk, &encrypted.commitment)
        );
        // One KEM key, eight addresses: all addresses share the same h_ek.
        assert!(w.addresses.iter().all(|a| address_from_ak(
            &g(), &a.ak, &a.nfpk, &w.scan.h_ek
        ) == a.address));
        // A different scanning key does not decrypt it.
        assert_eq!(
            wallet(99, 2).scan(1, &encrypted.commitment, &encrypted.ciphertext.0),
            Err(WalletError::NotMine)
        );
    }

    #[test]
    fn ciphertext_tampering_and_lengths_fail_cleanly() {
        let w = wallet(4, 2);
        let enc = encrypt_note(&g(), 0, &w.bundle(0).unwrap(), 7, [6; 32], [7; 32]).unwrap();
        let raw = enc.ciphertext.0;
        for position in [0usize, 1567, 1568, 1579, 1580, 1851] {
            let mut altered = raw;
            altered[position] ^= 0x80;
            assert_eq!(
                w.scan(0, &enc.commitment, &altered),
                Err(WalletError::NotMine),
                "tamper at {position}"
            );
        }
        assert_eq!(
            w.scan(0, &enc.commitment, &raw[..CIPHERTEXT_LEN - 1]),
            Err(WalletError::InvalidCiphertextLength)
        );
        // Output index and commitment are in AAD/T; changing either breaks the tag.
        assert_eq!(
            w.scan(1, &enc.commitment, &raw),
            Err(WalletError::NotMine)
        );
        let mut wrong_c = enc.commitment;
        wrong_c[0] ^= 1;
        assert_eq!(w.scan(0, &wrong_c, &raw), Err(WalletError::NotMine));
    }

    #[test]
    fn authenticated_malformed_notes_collapse_to_uniform_not_mine() {
        let w = wallet(6, 2);
        let recipient = w.bundle(0).unwrap();
        let view = w.export_view_key(0).unwrap();
        let wrong = wallet(0x77, 1);
        let note = Plaintext {
            version: 0,
            asset: 0,
            value: 11,
            address: recipient.address,
            rho: [1; 32],
            rcm: [2; 32],
        };
        let c = note_commitment(&g(), 0, 0, 11, &note.address, &note.rho, &note.rcm);
        let valid_pt = plaintext_bytes(&note).unwrap();

        let mut bad_padding_first = valid_pt;
        bad_padding_first[139] = 1;
        let mut bad_padding_last = valid_pt;
        bad_padding_last[PLAINTEXT_LEN - 1] = 1;
        let mut bad_version = valid_pt;
        bad_version[0] = 1;
        let mut bad_asset = valid_pt;
        bad_asset[2] = 1;
        let malformed = [
            ("padding-first", bad_padding_first),
            ("padding-last", bad_padding_last),
            ("version", bad_version),
            ("asset", bad_asset),
        ];
        for (label, pt) in malformed {
            let wire = authenticated_wire(&recipient, 0, &c, &pt, [9; 12], [8; 32]);
            assert_eq!(
                trial_decrypt(
                    &g(),
                    0,
                    0,
                    &c,
                    &wire,
                    &w.scan.decapsulation_key,
                    &w.scan.h_ek
                ),
                Err(WalletError::NotMine),
                "{label}: raw trial_decrypt"
            );
            assert_eq!(w.scan(0, &c, &wire), Err(WalletError::NotMine), "{label}: wallet");
            assert_eq!(
                view.trial_decrypt(&g(), 0, &c, &wire),
                Err(WalletError::NotMine),
                "{label}: view key"
            );
            assert_eq!(
                wrong.scan(0, &c, &wire),
                Err(WalletError::NotMine),
                "{label}: wrong key"
            );
            assert_eq!(
                trial_decrypt_detailed(
                    &g(),
                    0,
                    0,
                    &c,
                    &wire,
                    &w.scan.decapsulation_key,
                    &w.scan.h_ek
                ),
                Err(WalletError::InvalidPlaintext),
                "{label}: detailed diagnostic"
            );
            assert_eq!(
                w.scan_detailed(0, &c, &wire),
                Err(WalletError::InvalidPlaintext),
                "{label}: detailed wallet diagnostic"
            );
            assert_eq!(
                view.trial_decrypt_detailed(&g(), 0, &c, &wire),
                Err(WalletError::InvalidPlaintext),
                "{label}: detailed view diagnostic"
            );
            assert_eq!(
                wrong.scan_detailed(0, &c, &wire),
                Err(WalletError::NotMine),
                "{label}: wrong-key detailed diagnostic"
            );
        }

        // Authenticated T for C but plaintext opens a different commitment.
        let mut mismatch_pt = valid_pt;
        mismatch_pt[3] ^= 1;
        let wire = authenticated_wire(&recipient, 0, &c, &mismatch_pt, [9; 12], [8; 32]);
        assert_eq!(
            trial_decrypt(
                &g(),
                0,
                0,
                &c,
                &wire,
                &w.scan.decapsulation_key,
                &w.scan.h_ek
            ),
            Err(WalletError::NotMine)
        );
        assert_eq!(w.scan(0, &c, &wire), Err(WalletError::NotMine));
        assert_eq!(view.trial_decrypt(&g(), 0, &c, &wire), Err(WalletError::NotMine));
        assert_eq!(wrong.scan(0, &c, &wire), Err(WalletError::NotMine));
        assert_eq!(
            trial_decrypt_detailed(
                &g(),
                0,
                0,
                &c,
                &wire,
                &w.scan.decapsulation_key,
                &w.scan.h_ek
            ),
            Err(WalletError::CommitmentMismatch)
        );
        assert_eq!(
            w.scan_detailed(0, &c, &wire),
            Err(WalletError::CommitmentMismatch)
        );
        assert_eq!(
            view.trial_decrypt_detailed(&g(), 0, &c, &wire),
            Err(WalletError::CommitmentMismatch)
        );
        assert_eq!(wrong.scan_detailed(0, &c, &wire), Err(WalletError::NotMine));

        // A plaintext whose version byte does not match the transcript-bound
        // expected version still returns NotMine publicly.
        let wire =
            authenticated_wire_with_version(&recipient, 1, 0, &c, &valid_pt, [9; 12], [8; 32]);
        assert_eq!(
            trial_decrypt(&g(), 1, 0, &c, &wire, &w.scan.decapsulation_key, &w.scan.h_ek),
            Err(WalletError::NotMine)
        );
        assert_eq!(
            trial_decrypt_detailed(
                &g(),
                1,
                0,
                &c,
                &wire,
                &w.scan.decapsulation_key,
                &w.scan.h_ek
            ),
            Err(WalletError::InvalidPlaintext)
        );
    }

    #[test]
    fn view_key_decrypts_and_nullifies_but_excludes_spend_secret() {
        let w = wallet(7, 2);
        let enc = encrypt_note(&g(), 0, &w.bundle(1).unwrap(), 99, [1; 32], [2; 32]).unwrap();
        let vk = w.export_view_key(1).unwrap();
        let opened = vk.trial_decrypt(&g(), 0, &enc.commitment, &enc.ciphertext.0).unwrap();
        assert_eq!(opened.value, 99);
        assert_eq!(vk.address(&g()), w.addresses[1].address);
        assert_eq!(vk.nullifier(&g(), &enc.commitment), w.scan(0, &enc.commitment, &enc.ciphertext.0).unwrap().nullifier);
        assert_ne!(vk.nk, w.addresses[1].sk_spend);
        // ViewKey has exactly five fields; there is no spend-key field or spend API.
        let ViewKey { ak, nfpk, h_ek, dk_kem, nk } = &vk;
        assert_eq!(*ak, w.addresses[1].ak);
        assert_eq!(*nfpk, w.addresses[1].nfpk);
        assert_eq!(*h_ek, w.scan.h_ek);
        assert_eq!(*dk_kem, w.scan.decapsulation_key);
        assert_eq!(*nk, w.addresses[1].nk);
    }

    #[test]
    fn address_mismatch_and_unknown_address_collapse_to_uniform_not_mine() {
        let full = wallet(7, 2);
        let recipient = full.bundle(1).unwrap();
        let enc = encrypt_note(&g(), 0, &recipient, 555, [1; 32], [2; 32]).unwrap();
        let view0 = full.export_view_key(0).unwrap();

        assert_eq!(
            view0.trial_decrypt(&g(), 0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::NotMine)
        );
        assert_eq!(
            view0.trial_decrypt_detailed(&g(), 0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::AddressMismatch)
        );
        assert_eq!(wallet(0x88, 1).scan(0, &enc.commitment, &enc.ciphertext.0), Err(WalletError::NotMine));

        // The same scanning key without the recipient address in its table
        // must not reveal an AddressNotFound oracle publicly.
        let partial = WalletKeys::from_seed(g(), &[7; 32], 0, 1).unwrap();
        assert_eq!(
            partial.scan(0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::NotMine)
        );
        assert_eq!(
            partial.scan_detailed(0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::AddressNotFound)
        );
        let partial_view = partial.export_view_key(0).unwrap();
        assert_eq!(
            partial_view.trial_decrypt(&g(), 0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::NotMine)
        );
        assert_eq!(
            partial_view.trial_decrypt_detailed(&g(), 0, &enc.commitment, &enc.ciphertext.0),
            Err(WalletError::AddressMismatch)
        );
    }

    #[test]
    fn padding_validation_is_bitwise_and_checks_every_byte() {
        let w = wallet(8, 1);
        let recipient = w.bundle(0).unwrap();
        let note = Plaintext {
            version: 0,
            asset: 0,
            value: 17,
            address: recipient.address,
            rho: [3; 32],
            rcm: [4; 32],
        };
        let c = note_commitment(&g(), 0, 0, 17, &note.address, &note.rho, &note.rcm);
        let valid_pt = plaintext_bytes(&note).unwrap();
        let (_, valid) = decode_plaintext(&valid_pt);
        assert!(bool::from(valid));

        // Every padding byte must contribute to the validity mask; flipping
        // any one of them invalidates the plaintext.
        for position in 139..PLAINTEXT_LEN {
            let mut bad = valid_pt;
            bad[position] = 1;
            let (_, valid) = decode_plaintext(&bad);
            assert!(
                !bool::from(valid),
                "padding byte {position} did not contribute to the constant-time mask"
            );
        }

        // Authenticated wires with a bad byte at the beginning, middle and end
        // of the padding region all collapse to the same public error.
        for position in [139usize, 180, 254, 255] {
            let mut bad = valid_pt;
            bad[position] = 0x80;
            let wire = authenticated_wire(&recipient, 0, &c, &bad, [9; 12], [8; 32]);
            assert_eq!(w.scan(0, &c, &wire), Err(WalletError::NotMine));
            assert_eq!(
                trial_decrypt(
                    &g(),
                    0,
                    0,
                    &c,
                    &wire,
                    &w.scan.decapsulation_key,
                    &w.scan.h_ek
                ),
                Err(WalletError::NotMine)
            );
            assert_eq!(
                trial_decrypt_detailed(
                    &g(),
                    0,
                    0,
                    &c,
                    &wire,
                    &w.scan.decapsulation_key,
                    &w.scan.h_ek
                ),
                Err(WalletError::InvalidPlaintext),
                "padding byte {position}"
            );
        }
    }

    #[test]
    fn secret_bearing_types_redact_debug_and_implement_zeroization() {
        fn assert_zeroize<T: zeroize::Zeroize>() {}
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        assert_zeroize::<ScanKey>();
        assert_zeroize_on_drop::<ScanKey>();
        assert_zeroize::<AddressKeys>();
        assert_zeroize_on_drop::<AddressKeys>();
        assert_zeroize::<ViewKey>();
        assert_zeroize_on_drop::<ViewKey>();
        assert_zeroize::<NoteRandomness>();
        assert_zeroize_on_drop::<NoteRandomness>();
        assert_zeroize::<Plaintext>();
        assert_zeroize_on_drop::<Plaintext>();

        let w = wallet(9, 2);
        let view = w.export_view_key(1).unwrap();
        let rendered_wallet = format!("{w:?}");
        assert!(rendered_wallet.contains("<redacted>"));
        for secret in [
            format!("{:?}", w.scan.decapsulation_key),
            format!("{:?}", w.addresses[0].sk_spend),
            format!("{:?}", w.addresses[0].nk),
            format!("{:?}", w.addresses[1].sk_spend),
            format!("{:?}", w.addresses[1].nk),
            format!("{:?}", view.dk_kem),
            format!("{:?}", view.nk),
        ] {
            assert!(!rendered_wallet.contains(&secret));
        }
        let rendered_view = format!("{view:?}");
        assert!(rendered_view.contains("<redacted>"));
        assert!(!rendered_view.contains(&format!("{:?}", view.dk_kem)));
        assert!(!rendered_view.contains(&format!("{:?}", view.nk)));
        let rendered_address = format!("{:?}", w.addresses[0]);
        assert!(rendered_address.contains("<redacted>"));
        assert!(!rendered_address.contains(&format!("{:?}", w.addresses[0].sk_spend)));
        assert!(!rendered_address.contains(&format!("{:?}", w.addresses[0].nk)));

        let mut scan = w.scan.clone();
        scan.zeroize();
        assert!(scan.decapsulation_key.iter().all(|byte| *byte == 0));
        let mut address = w.addresses[0].clone();
        address.zeroize();
        assert!(address.sk_spend.iter().all(|byte| *byte == 0));
        assert!(address.nk.iter().all(|byte| *byte == 0));
        let mut view_copy = view.clone();
        view_copy.zeroize();
        assert!(view_copy.dk_kem.iter().all(|byte| *byte == 0));
        assert!(view_copy.nk.iter().all(|byte| *byte == 0));

        let enc = encrypt_note(&g(), 0, &w.bundle(0).unwrap(), 12345, [1; 32], [2; 32]).unwrap();
        let opened = w.scan(0, &enc.commitment, &enc.ciphertext.0).unwrap();
        let rendered_note = format!("{opened:?}");
        assert!(rendered_note.contains("<redacted>"));
        assert!(!rendered_note.contains(&format!("{:?}", opened.note.rho)));
        assert!(!rendered_note.contains(&format!("{:?}", opened.note.rcm)));
    }

    #[test]
    fn fresh_dummy_input_and_output_are_valid_fresh_and_zero_valued() {
        let a = fresh_dummy_input(&g()).unwrap();
        let b = fresh_dummy_input(&g()).unwrap();
        assert_ne!(a.address, b.address);
        assert_ne!(a.commitment, b.commitment);
        assert_ne!(a.nullifier, b.nullifier);
        assert_eq!(a.commitment, note_commitment(&g(), 0, 0, 0, &a.address, &a.rho, &a.rcm));
        let out = fresh_dummy_output(&g(), 1).unwrap();
        assert_eq!(out.ciphertext.0.len(), CIPHERTEXT_LEN);
        assert_eq!(out.ciphertext_hash, h_ct(&g(), 1, &out.ciphertext.0));
        // Throwaway secrets are not returned; decryption with any unrelated
        // scanning key must not succeed.
        assert!(wallet(32, 1)
            .scan(1, &out.commitment, &out.ciphertext.0)
            .is_err());
    }
}
