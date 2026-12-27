//! Phase V1-3 `pool_v1` wallet tests.
//!
//! Fast wallet-level tests use a deterministic relation-checking test prover
//! (never a production alternate).  Real Plonky3 proofs are exercised by
//! `real_proof_wallet_storage_e2e` with the frozen circuit and real verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use gram_circuit_v1::native::{hash_leaf_v1, hash_node_v1, relation_v1};
use gram_circuit_v1::types::{StatementV1, Val, FEE_MAX};
use gram_crypto::{aes256_gcm_encrypt, ml_kem};
use gram_pow::{
    ct_binding_digest_v1, encode_digest_v1, exit_openings_digest_v1, hash_pool_v1,
    note_aead_aad_v1, note_commitment_v1, note_plaintext_v1, normal_ct_v1, subsidy_atoms,
    validate_turnstile_exit_v1, view_tag_v1, CoinbaseOutputV1,
    CoinbaseV1, DigestV1, ExitOpeningV1, Header, CT_V1_LEN, EXIT_CT_MAGIC_V1,
    GENESIS_TIME, MAX_TARGET, CT_V1_AEAD_RANGE,
};
use gram_mempool::pool_v1::{
    Admission, ManualClock, Mempool as V1Mempool, MempoolConfig, RealMempoolVerifierV1,
};
use gram_mempool::RateKey;
use gram_storage::{
    commitment_empty_roots, BlockBody, BlockTemplate, BlockTransaction, Storage, TxKind,
};
use gram_types::{hash_tagged, Hash};
use gram_wallet::pow::{
    statement_and_witness_v1, DropReasonKind, NormalOutputV1, NoteOrigin, NoteStatus,
    PendingStatus, PowWallet, PowWalletError, RealSpendProverV1, ScanOutcome, SpendInputV1,
    TxProveRequestV1, TxProver, WalletEvent,
};
use gram_wallet::{
    address_from_sk_v1, aead_key_nonce_v1, commit_note_v1, decode_note_plaintext_v1,
    digest_to_field_v1,
    encrypt_note_v1, encrypt_note_v1_with_randomness, field_to_digest_v1, fresh_dummy_input_v1,
    nullifier_v1, path_root_v1, ScanTelemetry, WalletError,
    WalletKeys,
};
use zeroize::Zeroize;

fn chain_id() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn sh(tag: &str, seed: u64, index: u8) -> Hash {
    hash_tagged(tag, &[&seed.to_le_bytes(), &[index]])
}

fn words(hash: &Hash) -> [u32; 4] {
    std::array::from_fn(|index| {
        let raw = u32::from_le_bytes(hash[index * 4..index * 4 + 4].try_into().unwrap());
        raw % gram_pow::KOALA_BEAR_MODULUS
    })
}

fn digest(hash: &Hash) -> DigestV1 {
    std::array::from_fn(|index| {
        let raw = u32::from_le_bytes(hash[index * 4..index * 4 + 4].try_into().unwrap());
        raw % gram_pow::KOALA_BEAR_MODULUS
    })
}

fn digest_words(seed: u64, index: u8) -> [u32; 4] {
    words(&sh("gram/v1/wallet-test/words", seed, index))
}

fn random_nullifier(seed: u64, index: u8) -> DigestV1 {
    digest(&sh("gram/v1/wallet-test/nf", seed, index))
}

fn keys_for(seed_byte: u8) -> (Hash, DigestV1, WalletKeys) {
    let chain = chain_id();
    let keys = WalletKeys::from_seed(chain, &[seed_byte; 32], 0).unwrap();
    (chain, hash_pool_v1(&chain), keys)
}

fn words_canonical(seed: u64, index: u8) -> [u32; 4] {
    digest_words(seed, index)
}

/// Forge a structurally valid `ct_v1` whose AEAD opens arbitrary plaintext
/// bytes (still encrypted under the recipient bundle's real ML-KEM key).
fn forged_ciphertext(
    keys: &WalletKeys,
    plaintext: &[u8],
    seed: [u8; 32],
) -> [u8; CT_V1_LEN] {
    let bundle = keys.bundle();
    let (kem_ct, shared_secret) = ml_kem::encapsulate(&bundle.ek_kem, &seed).unwrap();
    let g_bytes = encode_digest_v1(&keys.g_pool1).unwrap();
    let tag = view_tag_v1(&shared_secret, &g_bytes);
    let empty_aead = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &kem_ct, &empty_aead);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let aead = aes256_gcm_encrypt(&key, &nonce, plaintext, &aad).unwrap();
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    assert_eq!(aead.len(), aead_bytes.len());
    aead_bytes.copy_from_slice(&aead);
    normal_ct_v1(tag, &kem_ct, &aead_bytes)
}

// ---------------------------------------------------------------------------
// Test prover: validates the full native relation, then emits a deterministic
// non-STARK proof placeholder bound to the exact statement. It is defined only
// in this integration test; production code never compiles it.
// ---------------------------------------------------------------------------

struct MockProver {
    calls: Arc<AtomicUsize>,
}

impl MockProver {
    fn new() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TxProver for MockProver {
    fn prove(&self, request: &TxProveRequestV1) -> Result<BlockTransaction, PowWalletError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (statement, witness) = statement_and_witness_v1(request)?;
        relation_v1(&statement, &witness)
            .map_err(|error| PowWalletError::Prover(format!("mock relation: {error:?}")))?;
        let mut proof = b"MOCK-V1".to_vec();
        proof.extend_from_slice(&statement.to_bytes().unwrap());
        let exit_openings = match request.kind {
            TxKind::Normal => None,
            TxKind::TurnstileExit => Some(std::array::from_fn(|index| ExitOpeningV1 {
                value: request.outputs[index].value,
                pk: request.outputs[index].pk,
                rho: request.outputs[index].rho,
                rcm: request.outputs[index].rcm,
            })),
        };
        Ok(BlockTransaction {
            statement,
            ct0: request.outputs[0].ciphertext,
            ct1: request.outputs[1].ciphertext,
            proof,
            exit_openings,
        })
    }
}

// ---------------------------------------------------------------------------
// Synthetic block fixture (no storage; enough for wallet-level reorg tests)
// ---------------------------------------------------------------------------

struct SChain {
    chain: Hash,
    g_pool1: DigestV1,
    blocks: Vec<BlockBody>,
    salt: u64,
}

impl SChain {
    fn new(chain: Hash) -> Self {
        let g_pool1 = hash_pool_v1(&chain);
        let header = Header::new(
            chain,
            0,
            [0u8; 64],
            GENESIS_TIME,
            MAX_TARGET,
            [0u8; 64],
            gram_pow::tx_merkle_root(&[]),
        );
        Self {
            chain,
            g_pool1,
            blocks: vec![BlockBody::genesis(header)],
            salt: 0,
        }
    }

    fn height(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }

    fn append(
        &mut self,
        mut coinbase: CoinbaseV1,
        transactions: Vec<BlockTransaction>,
    ) -> BlockBody {
        let height = self.blocks.len() as u64;
        assert_eq!(coinbase.height, height);
        coinbase.fees_total = transactions.iter().map(|tx| tx.statement.fee).sum();
        let coinbase = rebuild_coinbase_fees(&self.g_pool1, coinbase);
        let parent = self.blocks.last().unwrap().header.block_id();
        let timestamp = GENESIS_TIME + height * 120;
        let mut header = Header::new(
            self.chain,
            height,
            parent,
            timestamp,
            MAX_TARGET,
            [0u8; 64],
            [0u8; 64],
        );
        header.nonce = self.salt;
        self.salt += 1;
        let body = BlockBody {
            header,
            coinbase: Some(coinbase),
            transactions,
        };
        self.blocks.push(body.clone());
        body
    }

    fn append_simple(&mut self, coinbase_outputs: Vec<CoinbaseOutputV1>) -> BlockBody {
        let height = self.blocks.len() as u64;
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: coinbase_outputs,
        };
        self.append(coinbase, Vec::new())
    }

    fn truncate(&mut self, height: u64) {
        self.blocks.truncate(height as usize + 1);
    }

    fn body(&self, height: u64) -> &BlockBody {
        &self.blocks[height as usize]
    }
}

fn rebuild_coinbase_fees(g_pool1: &DigestV1, mut coinbase: CoinbaseV1) -> CoinbaseV1 {
    let _ = g_pool1;
    // Values already fit under subsidy + any reasonable fee total. The caller's
    // transactions set fees_total in append(); nothing else to rewrite.
    coinbase.subsidy = subsidy_atoms(coinbase.height);
    coinbase
}

fn owned_output(keys: &WalletKeys, value: u64, seed: u64, index: u8) -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value,
        pk: keys.pk,
        rho: digest_words(seed, index),
        rcm: digest_words(seed, index.wrapping_add(64)),
    }
}

fn foreign_output(keys: &WalletKeys, value: u64, seed: u64, index: u8) -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value,
        pk: keys.pk,
        rho: digest_words(seed, index),
        rcm: digest_words(seed, index.wrapping_add(64)),
    }
}

fn coinbase_owned(keys: &WalletKeys, height: u64, values: Vec<u64>, seed: u64) -> CoinbaseV1 {
    let outputs = values
        .into_iter()
        .enumerate()
        .map(|(index, value)| owned_output(keys, value, seed, index as u8))
        .collect();
    CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: 0,
        outputs,
    }
}

fn coinbase_foreign(foreign: &WalletKeys, height: u64, seed: u64) -> CoinbaseV1 {
    CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: 0,
        outputs: vec![foreign_output(foreign, 1, seed, 0)],
    }
}

fn tx_builder(
    g_pool1: &DigestV1,
    anchor: DigestV1,
    nf: [DigestV1; 2],
    coinbase_commitments: [DigestV1; 2],
    ct0: [u8; CT_V1_LEN],
    ct1: [u8; CT_V1_LEN],
    fee: u64,
) -> BlockTransaction {
    let ct_digest = ct_binding_digest_v1(g_pool1, &ct0, &ct1).unwrap();
    let statement = StatementV1 {
        g_pool1: digest_to_field_v1(g_pool1).unwrap(),
        anchor_root: digest_to_field_v1(&anchor).unwrap(),
        nf: [
            digest_to_field_v1(&nf[0]).unwrap(),
            digest_to_field_v1(&nf[1]).unwrap(),
        ],
        cm_out: [
            digest_to_field_v1(&coinbase_commitments[0]).unwrap(),
            digest_to_field_v1(&coinbase_commitments[1]).unwrap(),
        ],
        fee,
        ct_binding_digest: digest_to_field_v1(&ct_digest).unwrap(),
    };
    statement.validate().unwrap();
    BlockTransaction {
        statement,
        ct0,
        ct1,
        proof: Vec::new(),
        exit_openings: None,
    }
}

fn incoming_tx(
    recipient: &WalletKeys,
    g_pool1: &DigestV1,
    anchor: DigestV1,
    fee: u64,
    values: [u64; 2],
    seed: u64,
    nf_seed: u64,
) -> BlockTransaction {
    let bundle = recipient.bundle();
    let mut cts = [[0u8; CT_V1_LEN]; 2];
    let mut cms = [[0u32; 12]; 2];
    for index in 0..2usize {
        let rho = digest_words(seed, index as u8);
        let rcm = digest_words(seed, index as u8 + 32);
        let seed32: [u8; 32] = sh("gram/v1/wallet-test/encap", seed, index as u8)[..32]
            .try_into()
            .unwrap();
        let encrypted = encrypt_note_v1_with_randomness(
            g_pool1,
            &bundle,
            values[index],
            &rho,
            &rcm,
            &seed32,
        )
        .unwrap();
        cts[index] = encrypted.ciphertext;
        cms[index] = encrypted.commitment;
    }
    tx_builder(
        g_pool1,
        anchor,
        [random_nullifier(nf_seed, 0), random_nullifier(nf_seed, 1)],
        cms,
        cts[0],
        cts[1],
        fee,
    )
}

fn foreign_spend_tx(
    foreign: &WalletKeys,
    g_pool1: &DigestV1,
    anchor: DigestV1,
    spent_nullifier: DigestV1,
    fee: u64,
    seed: u64,
) -> BlockTransaction {
    let bundle = foreign.bundle();
    let mut cts = [[0u8; CT_V1_LEN]; 2];
    let mut cms = [[0u32; 12]; 2];
    for index in 0..2usize {
        let rho = digest_words(seed, index as u8);
        let rcm = digest_words(seed, index as u8 + 32);
        let seed32: [u8; 32] = sh("gram/v1/wallet-test/encap-f", seed, index as u8)[..32]
            .try_into()
            .unwrap();
        let encrypted = encrypt_note_v1_with_randomness(
            g_pool1,
            &bundle,
            1000 + index as u64,
            &rho,
            &rcm,
            &seed32,
        )
        .unwrap();
        cts[index] = encrypted.ciphertext;
        cms[index] = encrypted.commitment;
    }
    tx_builder(
        g_pool1,
        anchor,
        [spent_nullifier, random_nullifier(seed + 90_000, 7)],
        cms,
        cts[0],
        cts[1],
        fee,
    )
}

fn scan_from(
    chain: &SChain,
    wallet: &mut PowWallet,
    prover: &dyn TxProver,
    from_height: u64,
) -> Vec<ScanOutcome> {
    let mut outcomes = Vec::new();
    for body in &chain.blocks[from_height as usize..] {
        outcomes.push(wallet.scan_block(body, prover).unwrap());
    }
    outcomes
}

fn fresh_wallet(chain: &Hash, keys: &WalletKeys, threshold: u64) -> PowWallet {
    PowWallet::with_confirmations(*chain, keys.clone(), threshold).unwrap()
}

fn seal_connect_v1(
    st: &mut Storage,
    timestamp: u64,
    coinbase: CoinbaseV1,
    transactions: Vec<BlockTransaction>,
) -> BlockBody {
    let body = st
        .seal_next_block(BlockTemplate {
            timestamp,
            nonce: 0,
            coinbase,
            transactions,
        })
        .unwrap();
    st.connect_block(&body).unwrap();
    body
}

fn mine_owned_base(
    chain: &mut SChain,
    wallet: &mut PowWallet,
    keys: &WalletKeys,
    foreign: &WalletKeys,
    prover: &dyn TxProver,
    tip: u64,
    owned_values: Vec<u64>,
) {
    wallet.scan_block(chain.body(0), prover).unwrap();
    chain.append_simple(owned_values
        .iter()
        .enumerate()
        .map(|(index, value)| owned_output(keys, *value, 7001, index as u8))
        .collect());
    scan_from(chain, wallet, prover, 1);
    for height in (chain.height() + 1)..=tip {
        chain.append_simple(vec![foreign_output(foreign, 1, 7001 + height, 0)]);
    }
    scan_from(chain, wallet, prover, 2);
}

// ---------------------------------------------------------------------------
// 1. Identity, ct_v1, fast scan, telemetry and plaintext validation
// ---------------------------------------------------------------------------

#[test]
fn identity_ct_v1_fast_scan_and_200_foreign_output_telemetry() {
    let (chain, g_pool1, keys) = keys_for(0x11);
    let foreign = WalletKeys::from_seed(chain, &[0x77; 32], 0).unwrap();
    assert_eq!(keys.g_pool1, g_pool1);
    assert!(keys.sk.iter().all(|word| *word < gram_pow::KOALA_BEAR_MODULUS));
    assert_eq!(
        keys.pk,
        address_from_sk_v1(&g_pool1, &keys.sk).unwrap()
    );
    let restored = WalletKeys::from_seed(chain, &[0x11; 32], 0).unwrap();
    assert_eq!(restored.sk, keys.sk);
    assert_eq!(restored.pk, keys.pk);
    assert_eq!(restored.bundle().ek_kem, keys.bundle().ek_kem);
    let bundle = keys.bundle();
    bundle.validate(&g_pool1).unwrap();

    let rho = words_canonical(0xA, 1);
    let rcm = words_canonical(0xA, 2);
    let encrypted = encrypt_note_v1(&g_pool1, &bundle, 1_234, &rho, &rcm).unwrap();
    assert_eq!(encrypted.ciphertext[0], 1);
    assert_eq!(
        encrypted.commitment,
        commit_note_v1(&g_pool1, 1_234, &bundle.pk, &rho, &rcm).unwrap()
    );
    let mut telemetry = ScanTelemetry::default();
    let scanned = keys
        .scan_normal(
            &encrypted.commitment,
            &encrypted.ciphertext,
            &mut telemetry,
        )
        .unwrap();
    assert_eq!(scanned.value, 1_234);
    assert_eq!(scanned.rho, rho);
    assert_eq!(scanned.rcm, rcm);
    assert_eq!(scanned.nullifier, nullifier_v1(&g_pool1, &keys.sk, &rho).unwrap());
    assert_eq!(telemetry.normal_outputs, 1);
    assert_eq!(telemetry.kem_decaps, 1);
    assert_eq!(telemetry.view_tag_hits, 1);
    assert_eq!(telemetry.aead_decrypts, 1);
    assert_eq!(telemetry.plaintext_notes, 1);

    // A wrong expected statement commitment must not credit the note.
    let mut wrong = encrypted.commitment;
    wrong[0] ^= 1;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&wrong, &encrypted.ciphertext, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!(t.plaintext_notes, 0);
    // AEAD tampering and wrong version fail cleanly.
    let mut tampered = encrypted.ciphertext;
    tampered[1570] ^= 1;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&encrypted.commitment, &tampered, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!(t.aead_decrypts, 1);
    let mut bad_version = encrypted.ciphertext;
    bad_version[0] = 2;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&encrypted.commitment, &bad_version, &mut t),
        Err(WalletError::InvalidCiphertext)
    );

    // 256 foreign outputs plus 4 owned outputs. The view tag must filter almost
    // all AEAD work: AEAD is attempted only on tel.view_tag_hits.
    let mut aggregate = ScanTelemetry::default();
    let mut owned_hits = 0usize;
    for index in 0..256u64 {
        let recipient = if index % 64 == 37 { &keys } else { &foreign };
        let value = if recipient.pk == keys.pk { 10_000 + index } else { 1 + index };
        let rho = words_canonical(0xB000 + index, 1);
        let rcm = words_canonical(0xB000 + index, 2);
        let seed32: [u8; 32] = sh("gram/v1/wallet-test/many", index, 0)[..32]
            .try_into()
            .unwrap();
        let enc = encrypt_note_v1_with_randomness(
            &g_pool1,
            &recipient.bundle(),
            value,
            &rho,
            &rcm,
            &seed32,
        )
        .unwrap();
        let before = aggregate.plaintext_notes;
        if recipient.pk == keys.pk {
            owned_hits += 1;
            keys.scan_normal(&enc.commitment, &enc.ciphertext, &mut aggregate)
                .unwrap();
            assert_eq!(aggregate.plaintext_notes, before + 1);
        } else {
            assert!(keys
                .scan_normal(&enc.commitment, &enc.ciphertext, &mut aggregate)
                .is_err());
            assert_eq!(aggregate.plaintext_notes, before);
        }
    }
    assert_eq!(aggregate.normal_outputs, 256);
    assert_eq!(aggregate.kem_decaps, 256);
    assert_eq!(aggregate.aead_decrypts, aggregate.view_tag_hits);
    assert_eq!(aggregate.plaintext_notes, 4);
    assert_eq!(owned_hits, 4);
    assert!(
        aggregate.aead_decrypts < 32,
        "view-tag fast filter must avoid nearly all AEAD attempts: {aggregate:?}"
    );
    assert!(aggregate.view_tag_hits >= 4);

    // Exact note_plaintext_v1 validation.
    let plaintext = gram_pow::note_plaintext_v1(7, &rho, &rcm).unwrap();
    assert_eq!(decode_note_plaintext_v1(&plaintext).unwrap(), (7, rho, rcm));
    let mut zero_value = plaintext;
    zero_value[..8].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(decode_note_plaintext_v1(&zero_value), Err(WalletError::InvalidNoteValue));
    let mut bad_word = plaintext;
    bad_word[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(decode_note_plaintext_v1(&bad_word), Err(WalletError::NonCanonicalWord));
    let mut bad_padding = plaintext;
    bad_padding[40] = 1;
    assert_eq!(decode_note_plaintext_v1(&bad_padding), Err(WalletError::InvalidPadding));
    let mut bad_tail = plaintext;
    bad_tail[265] = 1;
    assert_eq!(decode_note_plaintext_v1(&bad_tail), Err(WalletError::InvalidPadding));

    // Fresh dummy inputs have fresh rho/nullifier and a valid zero opening.
    let dummy_a = fresh_dummy_input_v1(chain).unwrap();
    let dummy_b = fresh_dummy_input_v1(chain).unwrap();
    assert_eq!(dummy_a.value, 0);
    assert_ne!(dummy_a.rho, dummy_b.rho);
    assert_ne!(dummy_a.nullifier, dummy_b.nullifier);
    assert_eq!(
        dummy_a.pk,
        address_from_sk_v1(&g_pool1, &dummy_a.sk).unwrap()
    );
    assert_eq!(
        dummy_a.commitment,
        commit_note_v1(&g_pool1, 0, &dummy_a.pk, &dummy_a.rho, &dummy_a.rcm).unwrap()
    );
    assert_eq!(
        dummy_a.nullifier,
        nullifier_v1(&g_pool1, &dummy_a.sk, &dummy_a.rho).unwrap()
    );
}

#[test]
fn scan_normal_collapses_post_decapsulation_failures_and_rejects_zero_encryption() {
    let (chain, g_pool1, keys) = keys_for(0x14);
    let foreign = WalletKeys::from_seed(chain, &[0x15; 32], 0).unwrap();
    let recipient = keys.bundle();
    let rho = digest_words(0xAB, 1);
    let rcm = digest_words(0xAB, 2);
    let seed = [0x17u8; 32];

    // LOW-1: value==0 is rejected immediately by both encryption entry points.
    assert_eq!(
        encrypt_note_v1(&g_pool1, &recipient, 0, &rho, &rcm),
        Err(WalletError::InvalidNoteValue)
    );
    assert_eq!(
        encrypt_note_v1_with_randomness(&g_pool1, &recipient, 0, &rho, &rcm, &seed),
        Err(WalletError::InvalidNoteValue)
    );

    let valid_plaintext = note_plaintext_v1(5, &rho, &rcm).unwrap();
    let valid_ct = forged_ciphertext(&keys, &valid_plaintext, seed);
    let valid_cm = commit_note_v1(&g_pool1, 5, &keys.pk, &rho, &rcm).unwrap();
    let mut telemetry = ScanTelemetry::default();
    let note = keys
        .scan_normal(&valid_cm, &valid_ct, &mut telemetry)
        .unwrap();
    assert_eq!(note.value, 5);
    assert_eq!(telemetry.view_tag_hits, 1);
    assert_eq!(telemetry.aead_decrypts, 1);
    assert_eq!(telemetry.plaintext_notes, 1);

    // Every post-decapsulation failure below is collapsed to NotMine, even
    // though its AEAD tag is valid and its view tag hit.
    let mut wrong_cm = valid_cm;
    wrong_cm[0] ^= 1;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&wrong_cm, &valid_ct, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!((t.view_tag_hits, t.aead_decrypts, t.plaintext_notes), (1, 1, 0));

    // value == 0 with a valid AEAD tag.
    let mut zero_value = valid_plaintext;
    zero_value[..8].copy_from_slice(&0u64.to_le_bytes());
    let zero_ct = forged_ciphertext(&keys, &zero_value, [0x18; 32]);
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&valid_cm, &zero_ct, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!((t.view_tag_hits, t.aead_decrypts, t.plaintext_notes), (1, 1, 0));

    // Non-canonical rho and rcm words (AEAD still authenticates them).
    for (offset, seed) in [(8usize, [0x19u8; 32]), (24usize, [0x1Au8; 32])] {
        let mut plaintext = valid_plaintext;
        plaintext[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let ct = forged_ciphertext(&keys, &plaintext, seed);
        let mut t = ScanTelemetry::default();
        assert_eq!(
            keys.scan_normal(&valid_cm, &ct, &mut t),
            Err(WalletError::NotMine)
        );
        assert_eq!(t.aead_decrypts, 1);
        assert_eq!(t.plaintext_notes, 0);
    }

    // Non-zero padding at the first and last padding bytes.
    for (offset, seed) in [(40usize, [0x1Bu8; 32]), (265usize, [0x1Cu8; 32])] {
        let mut plaintext = valid_plaintext;
        plaintext[offset] = 1;
        let ct = forged_ciphertext(&keys, &plaintext, seed);
        let mut t = ScanTelemetry::default();
        assert_eq!(
            keys.scan_normal(&valid_cm, &ct, &mut t),
            Err(WalletError::NotMine)
        );
        assert_eq!(t.aead_decrypts, 1);
        assert_eq!(t.plaintext_notes, 0);
    }

    // View-tag miss: no AEAD attempt is made.
    let mut tag_miss = valid_ct;
    tag_miss[1] ^= 1;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&valid_cm, &tag_miss, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!((t.view_tag_hits, t.aead_decrypts, t.plaintext_notes), (0, 0, 0));

    // AEAD tag mismatch after a view-tag hit.
    let mut aead_fail = valid_ct;
    aead_fail[1570] ^= 1;
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&valid_cm, &aead_fail, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!((t.view_tag_hits, t.aead_decrypts, t.plaintext_notes), (1, 1, 0));

    // Bait: a fully valid ciphertext for another wallet's pk/KEM key.
    let bait = encrypt_note_v1_with_randomness(
        &g_pool1,
        &foreign.bundle(),
        9,
        &rho,
        &rcm,
        &[0x1Du8; 32],
    )
    .unwrap();
    let mut t = ScanTelemetry::default();
    assert_eq!(
        keys.scan_normal(&bait.commitment, &bait.ciphertext, &mut t),
        Err(WalletError::NotMine)
    );
    assert_eq!(t.plaintext_notes, 0);

    // LOW-1: WalletKeys implements Zeroize / ZeroizeOnDrop over its secrets.
    let mut wipe = keys.clone();
    wipe.zeroize();
    assert!(wipe.sk.iter().all(|word| *word == 0));
    assert!(wipe.kem.decapsulation_key.iter().all(|byte| *byte == 0));
    assert!(wipe.kem.encapsulation_key.iter().all(|byte| *byte == 0));
}

// ---------------------------------------------------------------------------
// 2. Coinbase ownership/maturity, activation order and reorg orphan removal
// ---------------------------------------------------------------------------

#[test]
fn coinbase_maturity_activation_and_reorg_orphan_notes() {
    let (chain, _g_pool1, keys) = keys_for(0x22);
    let foreign = WalletKeys::from_seed(chain, &[0x88; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    wallet.scan_block(sc.body(0), &prover).unwrap();
    sc.append_simple(vec![
        owned_output(&keys, 100, 1, 0),
        owned_output(&keys, 60, 1, 1),
    ]);
    let out = scan_from(&sc, &mut wallet, &prover, 1);
    assert_eq!(out[0].telemetry.coinbase_outputs, 2);
    assert_eq!(wallet.notes().count(), 2);
    let cm_a = wallet.notes().find(|note| note.value == 100).unwrap().commitment;
    let cm_b = wallet.notes().find(|note| note.value == 60).unwrap().commitment;
    assert_eq!(wallet.total_balance(), 160);
    assert_eq!(wallet.spendable_balance(), 0);
    assert!(matches!(
        wallet.note_status(&cm_a).unwrap(),
        NoteStatus::ImmatureCoinbase {
            activation_height: 101,
            activation_confirmations: 0,
            ..
        }
    ));
    for height in 2..=100u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, 100 + height, 0)]);
    }
    scan_from(&sc, &mut wallet, &prover, 2);
    assert_eq!(wallet.tip_height(), Some(100));
    assert!(wallet.commitment_log().is_empty());
    for height in 101..=105u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, 100 + height, 0)]);
        scan_from(&sc, &mut wallet, &prover, height);
    }
    let rec101 = wallet.scanned_height(101).unwrap();
    assert_eq!(rec101.activations.len(), 1);
    assert_eq!(rec101.activations[0].created_height, 1);
    assert_eq!(rec101.activations[0].commitments, vec![cm_a, cm_b]);
    assert_eq!(rec101.activations[0].leaf_indices, vec![0, 1]);
    assert_eq!(
        wallet.note_status(&cm_a).unwrap(),
        NoteStatus::ImmatureCoinbase {
            confirmations: 105,
            activation_height: 101,
            activation_confirmations: 5,
            required_activation_confirmations: 6,
        }
    );
    assert_eq!(wallet.spendable_balance(), 0);
    sc.append_simple(vec![foreign_output(&foreign, 1, 206, 0)]);
    scan_from(&sc, &mut wallet, &prover, 106);
    assert_eq!(wallet.note_status(&cm_a), Some(NoteStatus::Spendable));
    assert_eq!(wallet.spendable_balance(), 160);
    let witness = wallet.witness_for_note(&cm_a).unwrap();
    assert_eq!(witness.root, wallet.commitment_root());
    assert_eq!(
        path_root_v1(
            &wallet.g_pool1(),
            &cm_a,
            witness.leaf_index.unwrap() as u32,
            &witness.path
        )
        .unwrap(),
        witness.root
    );

    // Old branch gets an orphan-created owned coinbase at height 105.
    sc.truncate(104);
    sc.append_simple(vec![
        owned_output(&keys, 500, 9001, 0),
        owned_output(&keys, 500, 9001, 1),
    ]);
    let orphan_block = sc.blocks.last().unwrap().clone();
    let orphan_cms: Vec<DigestV1> = orphan_block
        .coinbase
        .as_ref()
        .unwrap()
        .outputs
        .iter()
        .map(|output| {
            note_commitment_v1(
                &wallet.g_pool1(),
                output.value,
                &output.pk,
                &output.rho,
                &output.rcm,
            )
            .unwrap()
        })
        .collect();
    sc.append_simple(vec![foreign_output(&foreign, 1, 9002, 0)]);
    scan_from(&sc, &mut wallet, &prover, 105);
    assert_eq!(wallet.tip_height(), Some(106));
    for cm in &orphan_cms {
        assert!(wallet.note(cm).is_some());
    }

    // New branch from common 104 has only foreign coinbases.
    sc.truncate(104);
    for height in 105..=108u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, 20_000 + height, 0)]);
    }
    let outcomes = scan_from(&sc, &mut wallet, &prover, 105);
    let reorg = outcomes[0].reorg.as_ref().unwrap();
    assert_eq!(reorg.common_ancestor_height, 104);
    assert_eq!(reorg.disconnected_blocks, 2);
    assert_eq!(wallet.tip_height(), Some(108));
    for cm in &orphan_cms {
        assert!(wallet.note(cm).is_none());
        assert_eq!(wallet.witness_for_note(cm), Err(PowWalletError::NoteNotFound(*cm)));
    }
    assert!(outcomes[0].events.iter().any(|event| matches!(
        event,
        WalletEvent::NoteOrphaned { commitment, .. } if orphan_cms.contains(commitment)
    )));
    // Height-1 notes were activated at 101, which remains canonical.
    assert_eq!(wallet.note(&cm_a).unwrap().value, 100);
    assert_eq!(wallet.note_status(&cm_a), Some(NoteStatus::Spendable));
    assert_eq!(wallet.total_balance(), 160);
    assert_eq!(wallet.spendable_balance(), 160);
    // Commitment log equals the leaves of the canonical synthetic chain.
    let mut expected = Vec::new();
    for height in 1..=sc.height() {
        let body = sc.body(height);
        if height > 100 {
            let source = sc.body(height - 100).coinbase.as_ref().unwrap();
            for output in &source.outputs {
                expected.push(
                    note_commitment_v1(
                        &wallet.g_pool1(),
                        output.value,
                        &output.pk,
                        &output.rho,
                        &output.rcm,
                    )
                    .unwrap(),
                );
            }
        }
        for tx in &body.transactions {
            if tx.kind().unwrap() == TxKind::Normal {
                expected.push(field_to_digest_v1(&tx.statement.cm_out[0]));
                expected.push(field_to_digest_v1(&tx.statement.cm_out[1]));
            }
        }
    }
    assert_eq!(wallet.commitment_log(), expected.as_slice());
    for (index, leaf) in expected.iter().enumerate() {
        assert_eq!(
            path_root_v1(
                &wallet.g_pool1(),
                leaf,
                index as u32,
                &wallet.commitment_path(index as u64).unwrap()
            )
            .unwrap(),
            wallet.commitment_root()
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Mock pending: 1-real + 1-dummy, fee/config, real TurnstileExit shape
// ---------------------------------------------------------------------------

#[test]
fn dummy_normal_and_turnstile_exit_shapes_with_fee_and_config() {
    let (chain, g_pool1, keys) = keys_for(0x33);
    let foreign = WalletKeys::from_seed(chain, &[0x99; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_a = wallet.notes().find(|note| note.value == 100).unwrap().commitment;
    let note_b = wallet.notes().find(|note| note.value == 60).unwrap().commitment;
    assert_eq!(wallet.spendable_balance(), 160);

    let out_ok = [
        NormalOutputV1 {
            recipient: keys.bundle(),
            value: 50,
        },
        NormalOutputV1 {
            recipient: keys.bundle(),
            value: 48,
        },
    ];
    // Fee bounds: zero fee is invalid for the frozen statement.
    let zero_fee = wallet.create_normal_spend(
        &prover,
        [SpendInputV1::Note(note_a), SpendInputV1::Dummy],
        out_ok.clone(),
        0,
    );
    assert!(matches!(zero_fee, Err(PowWalletError::InvalidSpend(_))));
    let huge_fee = wallet.create_normal_spend(
        &prover,
        [SpendInputV1::Note(note_a), SpendInputV1::Dummy],
        out_ok.clone(),
        FEE_MAX + 1,
    );
    assert!(matches!(huge_fee, Err(PowWalletError::InvalidSpend(_))));
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Dummy],
            out_ok.clone(),
            2,
        )
        .unwrap();
    assert_eq!(pending.kind, TxKind::Normal);
    assert_eq!(pending.status, PendingStatus::Pending);
    assert!(!pending.inputs[0].is_dummy);
    assert!(pending.inputs[1].is_dummy);
    assert_eq!(pending.inputs[1].value, 0);
    assert_eq!(pending.fee, 2);
    assert_eq!(prover.calls(), 1);
    assert_eq!(pending.output_openings[0].value, 50);
    assert_eq!(pending.output_openings[1].value, 48);
    assert_eq!(wallet.pending_for_note(&note_a), Some(pending.txid));
    assert_eq!(wallet.pending_for_note(&note_b), None);
    assert_eq!(wallet.note_status(&note_a), Some(NoteStatus::Reserved { txid: pending.txid }));
    assert_eq!(wallet.reserved_balance(), 100);
    assert_eq!(wallet.spendable_balance(), 60);

    // Confirm it on a synthetic block; outputs become unconfirmed wallet notes.
    let coinbase = coinbase_foreign(&foreign, 107, 300);
    let body = sc.append(coinbase, vec![pending.tx.clone()]);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 107 } if *txid == pending.txid
    )));
    assert_eq!(
        wallet.pending(&pending.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 107,
            block_id: body.header.block_id()
        }
    );
    assert_eq!(wallet.note_status(&note_a).unwrap(), NoteStatus::Spent {
        spend_height: 107,
        nullifier: pending.inputs[0].nullifier
    });
    assert_eq!(wallet.note_status(&note_b), Some(NoteStatus::Spendable));
    assert_eq!(wallet.spendable_balance(), 60);
    assert_eq!(wallet.unconfirmed_balance(), 98);
    assert_eq!(wallet.total_balance(), 158);
    // Configurable threshold: dropping it to 2 exposes the receipts earlier.
    wallet.set_normal_confirmations(2).unwrap();
    assert_eq!(wallet.unconfirmed_balance(), 98);
    wallet.set_normal_confirmations(1).unwrap();
    assert_eq!(wallet.unconfirmed_balance(), 0);
    assert_eq!(wallet.spendable_balance(), 158);
    wallet.set_normal_confirmations(6).unwrap();

    // Real TurnstileExit construction with 1 real + 1 dummy input.
    let openings = [
        ExitOpeningV1 {
            value: 50,
            pk: keys.bundle().pk,
            rho: digest_words(0xE1, 0),
            rcm: digest_words(0xE1, 1),
        },
        ExitOpeningV1 {
            value: 9,
            pk: keys.bundle().pk,
            rho: digest_words(0xE1, 2),
            rcm: digest_words(0xE1, 3),
        },
    ];
    let exit = wallet
        .create_turnstile_exit(
            &prover,
            [SpendInputV1::Note(note_b), SpendInputV1::Dummy],
            openings.clone(),
            1,
        )
        .unwrap();
    assert_eq!(exit.kind, TxKind::TurnstileExit);
    assert!(exit.inputs[1].is_dummy);
    assert_eq!(exit.tx.ct0[..16], EXIT_CT_MAGIC_V1);
    let digest_expected = exit_openings_digest_v1(&g_pool1, &openings).unwrap();
    assert_eq!(
        exit.tx.ct0[16..64],
        gram_pow::encode_digest_v1(&digest_expected).unwrap()
    );
    assert!(exit.tx.ct0[64..].iter().all(|byte| *byte == 0));
    assert!(exit.tx.ct1.iter().all(|byte| *byte == 0));
    assert_eq!(
        validate_turnstile_exit_v1(
            &g_pool1,
            &[
                field_to_digest_v1(&exit.tx.statement.cm_out[0]),
                field_to_digest_v1(&exit.tx.statement.cm_out[1]),
            ],
            &openings,
            &exit.tx.ct0,
            &exit.tx.ct1
        )
        .unwrap(),
        59
    );
    let before_leaves = wallet.commitment_log().len();
    let coinbase = coinbase_foreign(&foreign, 108, 301);
    let body = sc.append(coinbase, vec![exit.tx.clone()]);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::ExitClaimed { txid, height: 108, exit_value: 59 } if *txid == exit.txid
    )));
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 108 } if *txid == exit.txid
    )));
    let record = wallet.exit_record(&exit.txid).unwrap();
    assert_eq!(record.exit_value, 59);
    assert_eq!(record.openings, openings);
    assert_eq!(record.nullifiers, exit.tx.statement.nf.map(|nf| field_to_digest_v1(&nf)));
    // Height 108 activates coinbase 8 (one foreign leaf); exit outputs add none.
    assert_eq!(wallet.commitment_log().len(), before_leaves + 1);
    for cm in [
        field_to_digest_v1(&exit.tx.statement.cm_out[0]),
        field_to_digest_v1(&exit.tx.statement.cm_out[1]),
    ] {
        assert!(!wallet.commitment_log().contains(&cm));
    }
    assert_eq!(wallet.note_status(&note_b).unwrap(), NoteStatus::Spent {
        spend_height: 108,
        nullifier: exit.inputs[0].nullifier
    });
    assert_eq!(wallet.total_balance(), 98);
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(wallet.unconfirmed_balance(), 98);
}

// ---------------------------------------------------------------------------
// 4. Conflicting pending gets an explicit ConflictConfirmedSpent event
// ---------------------------------------------------------------------------

#[test]
fn pending_input_conflict_drops_and_releases_reservations() {
    let (chain, _g, keys) = keys_for(0x44);
    let foreign = WalletKeys::from_seed(chain, &[0xAA; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_ids: Vec<DigestV1> = wallet.notes().map(|note| note.commitment).collect();
    let (note_a, note_b) = (note_ids[0], note_ids[1]);
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    let nf_a = pending.inputs[0].nullifier;
    let anchor = wallet.commitment_root();
    let competing = foreign_spend_tx(&foreign, &wallet.g_pool1(), anchor, nf_a, 1, 0x55);
    let coinbase = coinbase_foreign(&foreign, 107, 302);
    let body = sc.append(coinbase, vec![competing]);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::ConflictConfirmedSpent { txid, nullifier, spent_height: 107 }
            if *txid == pending.txid && *nullifier == nf_a
    )));
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingDropped { txid, at_height: 107, reason }
            if *txid == pending.txid
                && matches!(reason, DropReasonKind::ConflictConfirmedSpent { nullifier, spent_height: 107 } if *nullifier == nf_a)
    )));
    let dropped = wallet.pending(&pending.txid).unwrap();
    assert!(matches!(dropped.status, PendingStatus::Dropped { at_height: 107, .. }));
    assert_eq!(wallet.pending_for_note(&note_a), None);
    assert_eq!(wallet.pending_for_note(&note_b), None);
    assert_eq!(wallet.note_status(&note_b), Some(NoteStatus::Spendable));
    assert_eq!(wallet.spendable_balance(), 60);
    assert_eq!(wallet.reserved_balance(), 0);
    assert_eq!(wallet.note_status(&note_a).unwrap(), NoteStatus::Spent {
        spend_height: 107,
        nullifier: nf_a
    });
}

// ---------------------------------------------------------------------------
// 5. Orphan-anchor new witnesses + fresh proof; old proof never reused
// ---------------------------------------------------------------------------

#[test]
fn orphan_anchor_reproofs_with_new_witnesses_and_replacement() {
    let (chain, _g, keys) = keys_for(0x55);
    let foreign = WalletKeys::from_seed(chain, &[0xBB; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_ids: Vec<DigestV1> = wallet.notes().map(|note| note.commitment).collect();
    let (note_a, note_b) = (note_ids[0], note_ids[1]);
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    assert_eq!(prover.calls(), 1);
    let old_txid = pending.txid;
    let old_proof = pending.tx.proof.clone();
    let old_anchor = pending.anchor_root;
    assert_eq!(pending.anchor_height, 106);

    // Reorg from common 105. The first new-branch block carries a foreign
    // transaction, so the new height-106 commitment root is genuinely
    // different from the orphaned anchor root.
    sc.truncate(105);
    wallet.scan_block(sc.body(105), &prover).unwrap(); // already canonical, no-op
    let anchor_105 = wallet.commitment_root_at(105).unwrap();
    let branch_tx = foreign_spend_tx(
        &foreign,
        &wallet.g_pool1(),
        anchor_105,
        random_nullifier(0x55AA, 0),
        1,
        0x55AA,
    );
    sc.append(coinbase_foreign(&foreign, 106, 50_106), vec![branch_tx]);
    for height in 107..=109u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, 50_000 + height, 0)]);
    }
    let outcomes = scan_from(&sc, &mut wallet, &prover, 106);
    assert_eq!(outcomes[0].reorg.as_ref().unwrap().common_ancestor_height, 105);
    assert!(outcomes[0].events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingReproved { old_txid: old, new_txid, .. }
            if *old == old_txid && *new_txid != old_txid
    )));
    assert_eq!(prover.calls(), 2);
    assert!(wallet.pending(&old_txid).is_none());
    let current = wallet
        .pending_outgoings()
        .find(|entry| entry.status.reserves())
        .unwrap()
        .clone();
    assert_ne!(current.txid, old_txid);
    assert_ne!(current.anchor_root, old_anchor);
    assert_eq!(current.anchor_height, 106);
    assert_eq!(current.anchor_root, wallet.commitment_root_at(106).unwrap());
    assert_eq!(current.status, PendingStatus::Pending);
    assert_eq!(current.lineage, vec![old_txid]);
    assert_eq!(current.reproof_count, 1);
    assert_ne!(current.tx.proof, old_proof);
    // Fresh witness paths recompute against the new canonical root.
    let w = wallet.witness_for_note(&note_a).unwrap();
    assert_eq!(w.root, wallet.commitment_root());
    assert_eq!(wallet.tip_height(), Some(109));
    assert_eq!(
        path_root_v1(&wallet.g_pool1(), &note_a, w.leaf_index.unwrap() as u32, &w.path).unwrap(),
        w.root
    );
    // The replacement confirms normally.
    let coinbase = coinbase_foreign(&foreign, 110, 303);
    let body = sc.append(coinbase, vec![current.tx.clone()]);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 110 } if *txid == current.txid
    )));
    assert_eq!(
        wallet.pending(&current.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 110,
            block_id: body.header.block_id()
        }
    );
    assert_eq!(prover.calls(), 2);
}

#[test]
fn invalid_competing_block_is_atomic_in_memory_and_on_reopen() {
    let (chain, _g, keys) = keys_for(0x91);
    let foreign = WalletKeys::from_seed(chain, &[0x93; 32], 0).unwrap();
    let prover = MockProver::new();
    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-atomic.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut sc = SChain::new(chain);
    let mut wallet =
        PowWallet::open_with_confirmations(&path, chain, keys.clone(), 6).unwrap();
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_a = wallet.notes().find(|note| note.value == 100).unwrap().commitment;
    let note_b = wallet.notes().find(|note| note.value == 60).unwrap().commitment;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    assert_eq!(prover.calls(), 1);
    let tip_before = wallet.tip_height();
    let tip_id_before = wallet.tip_block_id();
    let balances_before = wallet.balances();
    let log_before = wallet.commitment_log().to_vec();
    let root_before = wallet.commitment_root();
    let pending_before = wallet.pending(&pending.txid).unwrap().clone();
    let notes_before = wallet.notes().count();
    let ancestor_before = wallet.last_common_ancestor();
    let scanned_before: Vec<_> = wallet
        .scanned_heights()
        .map(|(height, record)| (height, record.block_id, record.commitment_root))
        .collect();
    assert_eq!(tip_before, Some(106));

    // A competing block at the tip height whose parent is the canonical
    // height-105 block. It would roll the staged wallet back to 105 before
    // failing coinbase validation (zero-valued output).
    let parent_id = sc.body(105).header.block_id();
    let mut header = Header::new(
        chain,
        106,
        parent_id,
        GENESIS_TIME + 106 * 120 + 7,
        MAX_TARGET,
        [0u8; 64],
        [0u8; 64],
    );
    header.nonce = 0xDEAD_BEEF;
    let bad_coinbase = CoinbaseV1 {
        version: 1,
        height: 106,
        subsidy: subsidy_atoms(106),
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value: 0,
            pk: keys.pk,
            rho: digest_words(0xDEAD, 0),
            rcm: digest_words(0xDEAD, 1),
        }],
    };
    let bad_block = BlockBody {
        header,
        coinbase: Some(bad_coinbase),
        transactions: Vec::new(),
    };
    let result = wallet.scan_block(&bad_block, &prover);
    assert!(
        matches!(result, Err(PowWalletError::InvalidBlock(_))),
        "invalid competing block must fail as InvalidBlock: {result:?}"
    );
    assert_eq!(wallet.tip_height(), tip_before);
    assert_eq!(wallet.tip_block_id(), tip_id_before);
    assert_eq!(wallet.balances(), balances_before);
    assert_eq!(wallet.commitment_log(), log_before.as_slice());
    assert_eq!(wallet.commitment_root(), root_before);
    assert_eq!(wallet.pending(&pending.txid), Some(&pending_before));
    assert_eq!(wallet.pending_outgoings().count(), 1);
    assert_eq!(wallet.notes().count(), notes_before);
    assert_eq!(wallet.last_common_ancestor(), ancestor_before);
    assert_eq!(prover.calls(), 1, "failed scan must not invoke the prover");
    let scanned_after: Vec<_> = wallet
        .scanned_heights()
        .map(|(height, record)| (height, record.block_id, record.commitment_root))
        .collect();
    assert_eq!(scanned_after, scanned_before);
    drop(wallet);

    // The failed staged rollback must never have reached redb: reopening sees
    // exactly the old canonical tip, log, balances and pending reservation.
    let reopened =
        PowWallet::open_with_confirmations(&path, chain, keys.clone(), 6).unwrap();
    assert_eq!(reopened.tip_height(), tip_before);
    assert_eq!(reopened.tip_block_id(), tip_id_before);
    assert_eq!(reopened.balances(), balances_before);
    assert_eq!(reopened.commitment_log(), log_before.as_slice());
    assert_eq!(reopened.commitment_root(), root_before);
    assert_eq!(reopened.pending(&pending.txid), Some(&pending_before));
    assert_eq!(reopened.pending_outgoings().count(), 1);
    assert_eq!(reopened.notes().count(), notes_before);
    assert_eq!(reopened.last_common_ancestor(), ancestor_before);
    assert_eq!(reopened.scanned_heights().count(), scanned_before.len());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn valid_reorg_across_coinbase_activation_preserves_pending_and_reproves_once() {
    let (chain, _g, keys) = keys_for(0x95);
    let foreign = WalletKeys::from_seed(chain, &[0x96; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_a = wallet.notes().find(|note| note.value == 100).unwrap().commitment;
    let note_b = wallet.notes().find(|note| note.value == 60).unwrap().commitment;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    assert_eq!(prover.calls(), 1);
    let old_txid = pending.txid;
    let old_proof = pending.tx.proof.clone();
    assert_eq!(pending.anchor_height, 106);

    // Reorg all the way to common height 100. On the new branch, height 101
    // activates the height-1 coinbase outputs again (crossing coinbase
    // activation h=100 -> B101); the pending inputs are exactly those notes.
    sc.truncate(100);
    let anchor_100 = wallet.commitment_root_at(100).unwrap();
    let branch_tx = foreign_spend_tx(
        &foreign,
        &wallet.g_pool1(),
        anchor_100,
        random_nullifier(0x9595, 0),
        1,
        0x9595,
    );
    sc.append(coinbase_foreign(&foreign, 101, 0x9596), vec![branch_tx]);
    for height in 102..=106u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, 0x9600 + height, 0)]);
    }
    let outcomes = scan_from(&sc, &mut wallet, &prover, 101);
    let first = &outcomes[0];
    assert_eq!(first.reorg.as_ref().unwrap().common_ancestor_height, 100);
    assert!(outcomes.iter().all(|outcome| !outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingDropped {
            reason: DropReasonKind::InputNotActivated { .. },
            ..
        }
    ))));
    assert!(first.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingReproved { old_txid: old, new_txid, .. }
            if *old == old_txid && *new_txid != old_txid
    )));
    // One proof for creation + at most one fresh reproof for the whole branch.
    assert_eq!(prover.calls(), 2);
    assert!(wallet.pending(&old_txid).is_none());
    let current = wallet
        .pending_outgoings()
        .find(|entry| entry.status.reserves())
        .unwrap()
        .clone();
    assert_eq!(current.status, PendingStatus::Pending);
    assert_eq!(current.anchor_height, 101);
    assert_eq!(current.anchor_root, wallet.commitment_root_at(101).unwrap());
    assert_eq!(current.lineage, vec![old_txid]);
    assert_eq!(current.reproof_count, 1);
    assert_ne!(current.tx.proof, old_proof);
    // The activated notes survived: they have fresh canonical witnesses.
    assert!(wallet.witness_for_note(&note_a).is_ok());
    assert!(wallet.witness_for_note(&note_b).is_ok());
    assert_eq!(wallet.tip_height(), Some(106));
}

// ---------------------------------------------------------------------------
// 6. Durable snapshot round-trip
// ---------------------------------------------------------------------------

#[test]
fn durable_snapshot_round_trip() {
    let (chain, _g, keys) = keys_for(0x66);
    let foreign = WalletKeys::from_seed(chain, &[0xCC; 32], 0).unwrap();
    let prover = MockProver::new();
    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-durable.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut sc = SChain::new(chain);
    {
        let mut wallet =
            PowWallet::open_with_confirmations(&path, chain, keys.clone(), 6).unwrap();
        mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
        let note_ids: Vec<DigestV1> = wallet.notes().map(|note| note.commitment).collect();
        let pending = wallet
            .create_normal_spend(
                &prover,
                [SpendInputV1::Note(note_ids[0]), SpendInputV1::Note(note_ids[1])],
                [
                    NormalOutputV1 {
                        recipient: keys.bundle(),
                        value: 80,
                    },
                    NormalOutputV1 {
                        recipient: keys.bundle(),
                        value: 73,
                    },
                ],
                7,
            )
            .unwrap();
        assert_eq!(wallet.tip_height(), Some(106));
        assert_eq!(wallet.pending(&pending.txid).unwrap().txid, pending.txid);
        drop(wallet);
        let wallet =
            PowWallet::open_with_confirmations(&path, chain, keys.clone(), 6).unwrap();
        assert_eq!(wallet.tip_height(), Some(106));
        assert_eq!(wallet.notes().count(), 2);
        assert_eq!(wallet.pending(&pending.txid), Some(&pending));
        assert_eq!(wallet.reserved_balance(), 160);
        assert_eq!(wallet.scanned_height(101).unwrap().activations.len(), 1);
    }
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// 8. Mandatory real wallet -> mempool -> storage lifecycle
// ---------------------------------------------------------------------------

#[test]
fn real_wallet_mempool_storage_lifecycle_reorg_reproof_conflict_exit() {
    use gram_storage::{empty_state_root, ValidationMode};

    let chain = chain_id();
    let wallet_a = WalletKeys::from_seed(chain, &[0x41; 32], 0).unwrap();
    let wallet_b = WalletKeys::from_seed(chain, &[0x42; 32], 0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0x43; 32], 0).unwrap();
    assert_ne!(wallet_a.pk, wallet_b.pk);
    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-lifecycle.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut st = Storage::open_with_mode(
        &path,
        chain,
        Some(empty_state_root(&chain)),
        ValidationMode::SkipPow,
    )
    .unwrap();
    let genesis_header = Header::new(
        chain,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&chain),
        gram_pow::tx_merkle_root(&[]),
    );
    st.initialize_genesis_with_time(&genesis_header, 0, GENESIS_TIME)
        .unwrap();
    let mut a = PowWallet::new(chain, wallet_a.clone()).unwrap();
    let mut b = PowWallet::new(chain, wallet_b.clone()).unwrap();
    let prover = RealSpendProverV1;
    let mut ids = vec![genesis_header.block_id()];
    let mut ts = GENESIS_TIME;
    let genesis = BlockBody::genesis(genesis_header);
    a.scan_block(&genesis, &prover).unwrap();
    b.scan_block(&genesis, &prover).unwrap();
    let foreign_coinbase = |height: u64, fees: u64, seed: u64| CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: fees,
        outputs: vec![foreign_output(&foreign, 1, seed, 0)],
    };

    // Height 1 mints four notes for wallet A and two for wallet B, all public.
    ts += 120;
    let coinbase1 = CoinbaseV1 {
        version: 1,
        height: 1,
        subsidy: subsidy_atoms(1),
        fees_total: 0,
        outputs: vec![
            CoinbaseOutputV1 {
                value: 100,
                pk: wallet_a.pk,
                rho: digest_words(0x9001, 0),
                rcm: digest_words(0x9001, 64),
            },
            CoinbaseOutputV1 {
                value: 60,
                pk: wallet_a.pk,
                rho: digest_words(0x9001, 1),
                rcm: digest_words(0x9001, 65),
            },
            CoinbaseOutputV1 {
                value: 80,
                pk: wallet_a.pk,
                rho: digest_words(0x9001, 2),
                rcm: digest_words(0x9001, 66),
            },
            CoinbaseOutputV1 {
                value: 70,
                pk: wallet_a.pk,
                rho: digest_words(0x9001, 3),
                rcm: digest_words(0x9001, 67),
            },
            CoinbaseOutputV1 {
                value: 50,
                pk: wallet_b.pk,
                rho: digest_words(0x9001, 4),
                rcm: digest_words(0x9001, 68),
            },
            CoinbaseOutputV1 {
                value: 40,
                pk: wallet_b.pk,
                rho: digest_words(0x9001, 5),
                rcm: digest_words(0x9001, 69),
            },
        ],
    };
    let body1 = seal_connect_v1(&mut st, ts, coinbase1, Vec::new());
    ids.push(body1.header.block_id());
    a.scan_block(&body1, &prover).unwrap();
    b.scan_block(&body1, &prover).unwrap();
    for height in 2..=106u64 {
        ts += 120;
        let body = seal_connect_v1(
            &mut st,
            ts,
            foreign_coinbase(height, 0, 0x9000 + height),
            Vec::new(),
        );
        ids.push(body.header.block_id());
        a.scan_block(&body, &prover).unwrap();
        b.scan_block(&body, &prover).unwrap();
    }
    assert_eq!(st.tip().unwrap().height, 106);
    assert_eq!(a.spendable_balance(), 100 + 60 + 80 + 70);
    assert_eq!(b.spendable_balance(), 50 + 40);
    let a100 = a.notes().find(|note| note.value == 100).unwrap().commitment;
    let a60 = a.notes().find(|note| note.value == 60).unwrap().commitment;
    let a80 = a.notes().find(|note| note.value == 80).unwrap().commitment;
    let a70 = a.notes().find(|note| note.value == 70).unwrap().commitment;
    let common104_id = ids[104];
    let common104_ts = st
        .header_by_id(&common104_id)
        .unwrap()
        .unwrap()
        .timestamp;
    let clock = ManualClock::new(1_000_000);

    // --- 1. Wallet A real Normal proof -> mempool -> template -> storage. ---
    let p1 = a
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(a100), SpendInputV1::Note(a60)],
            [
                NormalOutputV1 {
                    recipient: wallet_a.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: wallet_a.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    assert!(p1.tx.proof.starts_with(b"GRAMV1P\0"), "real ProofV1");
    assert_eq!(p1.anchor_height, 106);
    let mut mempool1 = V1Mempool::new(MempoolConfig::default());
    let admission1 = mempool1
        .submit_and_verify(
            p1.tx.clone(),
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission1, Admission::Accepted { txid } if txid == p1.txid));
    let template1 = mempool1.template();
    assert_eq!(template1.len(), 1);
    assert_eq!(template1[0], p1.tx);
    let body107 = seal_connect_v1(
        &mut st,
        common104_ts + 3 * 120,
        foreign_coinbase(107, 7, 0x9101),
        template1,
    );
    let outcome_a1 = a.scan_block(&body107, &prover).unwrap();
    assert!(outcome_a1.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 107 } if *txid == p1.txid
    )));
    assert_eq!(
        a.pending(&p1.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 107,
            block_id: body107.header.block_id()
        }
    );
    assert!(st.is_proof_verified(&p1.txid).unwrap());
    // Wallet B (different pk) fast view-tag scans the two Normal outputs but
    // never attempts AEAD without a tag hit and never credits A's notes.
    let b_scan1 = b.scan_block(&body107, &prover).unwrap();
    assert_eq!(b_scan1.telemetry.normal_outputs, 2);
    assert_eq!(b_scan1.telemetry.kem_decaps, 2);
    assert_eq!(b_scan1.telemetry.aead_decrypts, b_scan1.telemetry.view_tag_hits);
    assert_eq!(b_scan1.telemetry.plaintext_notes, 0);
    assert_eq!(b.notes().count(), 2);
    assert_eq!(b.total_balance(), 90);
    assert_eq!(b.spendable_balance(), 90);
    assert_eq!(a.commitment_root(), st.state().unwrap().commitment_root);
    assert_eq!(
        a.commitment_log().len() as u64,
        st.state().unwrap().commitment_leaf_count
    );

    // --- 2. Reorg orphans the old anchor; wallet A re-proves for real. ----
    st.rollback_to(common104_id).unwrap();
    let body106b = seal_connect_v1(
        &mut st,
        common104_ts + 120,
        foreign_coinbase(105, 0, 0x9201),
        Vec::new(),
    );
    let reorg1 = a.scan_block(&body106b, &prover).unwrap();
    assert_eq!(reorg1.reorg.as_ref().unwrap().common_ancestor_height, 104);
    b.scan_block(&body106b, &prover).unwrap();
    let body106b2 = seal_connect_v1(
        &mut st,
        common104_ts + 2 * 120,
        foreign_coinbase(106, 0, 0x9203),
        Vec::new(),
    );
    a.scan_block(&body106b2, &prover).unwrap();
    b.scan_block(&body106b2, &prover).unwrap();
    assert!(a.pending(&p1.txid).is_none());
    let p2 = a
        .pending_outgoings()
        .find(|entry| entry.status.reserves())
        .unwrap()
        .clone();
    assert_ne!(p2.txid, p1.txid);
    assert_eq!(p2.anchor_height, 105);
    assert_eq!(p2.anchor_root, a.commitment_root_at(105).unwrap());
    assert_eq!(p2.lineage, vec![p1.txid]);
    assert_eq!(p2.reproof_count, 1);
    assert_ne!(p2.tx.proof, p1.tx.proof);
    assert!(p2.tx.proof.starts_with(b"GRAMV1P\0"), "fresh real ProofV1");
    let mut mempool2 = V1Mempool::new(MempoolConfig::default());
    let admission2 = mempool2
        .submit_and_verify(
            p2.tx.clone(),
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission2, Admission::Accepted { txid } if txid == p2.txid));
    let template2 = mempool2.template();
    assert_eq!(template2.len(), 1);
    assert_eq!(template2[0], p2.tx);
    let body107b = seal_connect_v1(
        &mut st,
        common104_ts + 3 * 120,
        foreign_coinbase(107, 7, 0x9202),
        template2,
    );
    let outcome_a2 = a.scan_block(&body107b, &prover).unwrap();
    assert!(outcome_a2.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 107 } if *txid == p2.txid
    )));
    assert_eq!(
        a.pending(&p2.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 107,
            block_id: body107b.header.block_id()
        }
    );
    let b_scan2 = b.scan_block(&body107b, &prover).unwrap();
    assert_eq!(b_scan2.telemetry.normal_outputs, 2);
    assert_eq!(b_scan2.telemetry.plaintext_notes, 0);
    assert_eq!(b.notes().count(), 2);

    // --- 3. Second reorg + old real proof P1 as canonical conflicting spend.
    st.rollback_to(common104_id).unwrap();
    let body106c = seal_connect_v1(
        &mut st,
        common104_ts + 120,
        foreign_coinbase(105, 0, 0x9301),
        Vec::new(),
    );
    let reorg2 = a.scan_block(&body106c, &prover).unwrap();
    assert_eq!(reorg2.reorg.as_ref().unwrap().common_ancestor_height, 104);
    b.scan_block(&body106c, &prover).unwrap();
    let body106c2 = seal_connect_v1(
        &mut st,
        common104_ts + 2 * 120,
        foreign_coinbase(106, 0, 0x9303),
        Vec::new(),
    );
    a.scan_block(&body106c2, &prover).unwrap();
    b.scan_block(&body106c2, &prover).unwrap();
    // P2's anchor root (height 105) is still canonical, so the wallet keeps
    // the same P2 transaction pending without reusing any orphaned proof.
    let requeued = a.pending(&p2.txid).unwrap();
    assert_eq!(requeued.status, PendingStatus::Pending);
    assert_eq!(requeued.anchor_height, 105);
    assert_eq!(requeued.reproof_count, 1);
    let mut mempool3 = V1Mempool::new(MempoolConfig::default());
    let admission3 = mempool3
        .submit_and_verify(
            p1.tx.clone(),
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission3, Admission::Accepted { txid } if txid == p1.txid));
    let template3 = mempool3.template();
    assert_eq!(template3.len(), 1);
    assert_eq!(template3[0], p1.tx);
    let body107c = seal_connect_v1(
        &mut st,
        common104_ts + 3 * 120,
        foreign_coinbase(107, 7, 0x9302),
        template3,
    );
    let outcome_c = a.scan_block(&body107c, &prover).unwrap();
    let p2_nullifier = p2.inputs[0].nullifier;
    assert!(outcome_c.events.iter().any(|event| matches!(
        event,
        WalletEvent::ConflictConfirmedSpent { txid, nullifier, spent_height: 107 }
            if *txid == p2.txid && *nullifier == p2_nullifier
    )));
    assert!(matches!(
        a.pending(&p2.txid).unwrap().status,
        PendingStatus::Dropped {
            at_height: 107,
            reason: DropReasonKind::ConflictConfirmedSpent { spent_height: 107, .. }
        }
    ));
    assert_eq!(a.pending_for_note(&a100), None);
    assert_eq!(a.note_status(&a100).unwrap(), NoteStatus::Spent {
        spend_height: 107,
        nullifier: p2_nullifier
    });
    assert_eq!(a.note_status(&a80), Some(NoteStatus::Spendable));
    assert_eq!(a.note_status(&a70), Some(NoteStatus::Spendable));
    let b_scan3 = b.scan_block(&body107c, &prover).unwrap();
    assert_eq!(b_scan3.telemetry.normal_outputs, 2);
    assert_eq!(b_scan3.telemetry.plaintext_notes, 0);

    // --- 4. Real TurnstileExit through mempool -> storage. -----------------
    let openings = [
        ExitOpeningV1 {
            value: 80,
            pk: foreign.pk,
            rho: digest_words(0x9401, 0),
            rcm: digest_words(0x9401, 1),
        },
        ExitOpeningV1 {
            value: 63,
            pk: foreign.pk,
            rho: digest_words(0x9401, 2),
            rcm: digest_words(0x9401, 3),
        },
    ];
    let exit = a
        .create_turnstile_exit(
            &prover,
            [SpendInputV1::Note(a80), SpendInputV1::Note(a70)],
            openings.clone(),
            7,
        )
        .unwrap();
    assert!(exit.tx.proof.starts_with(b"GRAMV1P\0"), "real exit ProofV1");
    assert_eq!(exit.tx.ct0[..16], EXIT_CT_MAGIC_V1);
    assert!(exit.tx.ct1.iter().all(|byte| *byte == 0));
    let mut mempool4 = V1Mempool::new(MempoolConfig::default());
    let admission4 = mempool4
        .submit_and_verify(
            exit.tx.clone(),
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission4, Admission::Accepted { txid } if txid == exit.txid));
    let template4 = mempool4.template();
    assert_eq!(template4.len(), 1);
    assert_eq!(template4[0], exit.tx);
    let body108 = seal_connect_v1(
        &mut st,
        common104_ts + 4 * 120,
        foreign_coinbase(108, 7, 0x9402),
        template4,
    );
    let outcome_exit = a.scan_block(&body108, &prover).unwrap();
    assert!(outcome_exit.events.iter().any(|event| matches!(
        event,
        WalletEvent::ExitClaimed { txid, height: 108, exit_value: 143 }
            if *txid == exit.txid
    )));
    assert!(outcome_exit.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 108 } if *txid == exit.txid
    )));
    let record = a.exit_record(&exit.txid).unwrap();
    assert_eq!(record.exit_value, 143);
    assert_eq!(record.openings, openings);
    let claim = st.exit_claim(&exit.txid).unwrap().unwrap();
    assert_eq!(claim.exit_value, 143);
    assert_eq!(claim.height, 108);
    assert_eq!(
        a.pending(&exit.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 108,
            block_id: body108.header.block_id()
        }
    );
    let b_scan4 = b.scan_block(&body108, &prover).unwrap();
    assert_eq!(b_scan4.telemetry.normal_outputs, 0);
    assert_eq!(b.notes().count(), 2);
    assert_eq!(b.total_balance(), 90);
    assert_eq!(a.commitment_root(), st.state().unwrap().commitment_root);
    assert_eq!(
        a.commitment_log().len() as u64,
        st.state().unwrap().commitment_leaf_count
    );
    for opening in &openings {
        let cm = note_commitment_v1(
            &wallet_a.g_pool1,
            opening.value,
            &opening.pk,
            &opening.rho,
            &opening.rcm,
        )
        .unwrap();
        assert!(!a.commitment_log().contains(&cm));
    }
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// 7. Real proof wallet <-> storage E2E (Normal, then real TurnstileExit)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 6b. Randomized multi-branch wallet oracle (synthetic relation-checked txs)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RefTree {
    g_field: [Val; 12],
    zeros: [DigestV1; 33],
    nodes: [BTreeMap<u64, DigestV1>; 33],
    filled: u64,
    root: DigestV1,
}

impl RefTree {
    fn new(g_pool1: &DigestV1) -> Self {
        let zeros = commitment_empty_roots(g_pool1);
        Self {
            g_field: digest_to_field_v1(g_pool1).unwrap(),
            root: zeros[32],
            zeros,
            nodes: std::array::from_fn(|_| BTreeMap::new()),
            filled: 0,
        }
    }
    fn append(&mut self, commitment: &DigestV1) {
        let index = self.filled;
        let mut current = field_to_digest_v1(&hash_leaf_v1(
            &self.g_field,
            &digest_to_field_v1(commitment).unwrap(),
        ));
        self.nodes[0].insert(index, current);
        for level in 0..32usize {
            let sibling = self.nodes[level]
                .get(&((index >> level) ^ 1))
                .copied()
                .unwrap_or(self.zeros[level]);
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = field_to_digest_v1(&hash_node_v1(
                &self.g_field,
                level as u32,
                &digest_to_field_v1(&left).unwrap(),
                &digest_to_field_v1(&right).unwrap(),
            ));
            self.nodes[level + 1].insert(index >> (level + 1), current);
        }
        self.filled += 1;
        self.root = current;
    }
    fn path(&self, index: u64) -> [DigestV1; 32] {
        std::array::from_fn(|level| {
            self.nodes[level]
                .get(&((index >> level) ^ 1))
                .copied()
                .unwrap_or(self.zeros[level])
        })
    }
}

#[derive(Clone)]
struct RefNote {
    nullifier: DigestV1,
    value: u64,
    origin: NoteOrigin,
    created_height: u64,
}

struct RefModel {
    notes: BTreeMap<DigestV1, RefNote>,
    spent: BTreeMap<DigestV1, u64>,
    log: Vec<DigestV1>,
    roots: Vec<DigestV1>,
    by_height: Vec<Vec<DigestV1>>,
    created_by_height: Vec<Vec<DigestV1>>,
    tree: RefTree,
}

impl RefModel {
    fn build(sc: &SChain, keys: &WalletKeys) -> Self {
        let g = keys.g_pool1;
        let mut notes: BTreeMap<DigestV1, RefNote> = BTreeMap::new();
        let mut spent: BTreeMap<DigestV1, u64> = BTreeMap::new();
        let mut log = Vec::new();
        let mut roots = Vec::new();
        let mut by_height = Vec::new();
        let mut created_by_height = Vec::new();
        let mut tree = RefTree::new(&g);
        let mut coinbase_cms: Vec<Vec<DigestV1>> = Vec::new();
        for (height, body) in sc.blocks.iter().enumerate() {
            let height = height as u64;
            let mut cms = Vec::new();
            if let Some(coinbase) = &body.coinbase {
                for output in &coinbase.outputs {
                    cms.push(
                        note_commitment_v1(
                            &g,
                            output.value,
                            &output.pk,
                            &output.rho,
                            &output.rcm,
                        )
                        .unwrap(),
                    );
                }
            }
            coinbase_cms.push(cms);
            let mut leaves = Vec::new();
            let mut created = Vec::new();
            if height > 100 {
                for commitment in &coinbase_cms[(height - 100) as usize] {
                    leaves.push(*commitment);
                    tree.append(commitment);
                }
            }
            if let Some(coinbase) = &body.coinbase {
                for (output, cm) in coinbase.outputs.iter().zip(coinbase_cms[height as usize].iter()) {
                    if output.pk == keys.pk {
                        notes.insert(
                            *cm,
                            RefNote {
                                nullifier: nullifier_v1(&g, &keys.sk, &output.rho).unwrap(),
                                value: output.value,
                                origin: NoteOrigin::Coinbase,
                                created_height: height,
                            },
                        );
                        created.push(*cm);
                    }
                }
            }
            for tx in &body.transactions {
                for nf in &tx.statement.nf {
                    spent.insert(field_to_digest_v1(nf), height);
                }
                if tx.kind().unwrap() == TxKind::Normal {
                    for index in 0..2usize {
                        let cm = field_to_digest_v1(&tx.statement.cm_out[index]);
                        leaves.push(cm);
                        tree.append(&cm);
                        let ct = if index == 0 { &tx.ct0 } else { &tx.ct1 };
                        let mut telemetry = ScanTelemetry::default();
                        if let Ok(note) = keys.scan_normal(&cm, ct, &mut telemetry) {
                            notes.insert(
                                cm,
                                RefNote {
                                    nullifier: note.nullifier,
                                    value: note.value,
                                    origin: NoteOrigin::Normal,
                                    created_height: height,
                                },
                            );
                            created.push(cm);
                        }
                    }
                }
            }
            log.extend_from_slice(&leaves);
            roots.push(tree.root);
            by_height.push(leaves);
            created_by_height.push(created);
        }
        Self {
            notes,
            spent,
            log,
            roots,
            by_height,
            created_by_height,
            tree,
        }
    }

    fn status(&self, note: &RefNote, tip: u64, threshold: u64) -> NoteStatus {
        if let Some(&spend_height) = self.spent.get(&note.nullifier) {
            return NoteStatus::Spent {
                spend_height,
                nullifier: note.nullifier,
            };
        }
        match note.origin {
            NoteOrigin::Coinbase => {
                let activation_height = note.created_height + 100;
                let activation_confirmations = if tip >= activation_height {
                    tip - activation_height + 1
                } else {
                    0
                };
                let required = 6u64.max(threshold);
                if activation_confirmations < required {
                    return NoteStatus::ImmatureCoinbase {
                        confirmations: tip - note.created_height + 1,
                        activation_height,
                        activation_confirmations,
                        required_activation_confirmations: required,
                    };
                }
            }
            NoteOrigin::Normal => {
                let confirmations = tip - note.created_height + 1;
                if confirmations < threshold {
                    return NoteStatus::Unconfirmed {
                        confirmations,
                        required: threshold,
                    };
                }
            }
        }
        NoteStatus::Spendable
    }
}

fn assert_v1_oracle(wallet: &PowWallet, sc: &SChain, keys: &WalletKeys, threshold: u64) {
    let reference = RefModel::build(sc, keys);
    assert_eq!(wallet.tip_height(), Some(sc.height()));
    assert_eq!(wallet.tip_block_id(), Some(sc.body(sc.height()).header.block_id()));
    assert_eq!(wallet.commitment_log(), reference.log.as_slice());
    assert_eq!(wallet.commitment_root(), reference.roots.last().copied().unwrap());
    let wallet_notes: Vec<DigestV1> = wallet.notes().map(|note| note.commitment).collect();
    let ref_notes: Vec<DigestV1> = reference.notes.keys().copied().collect();
    assert_eq!(wallet_notes, ref_notes);
    for (commitment, expected) in &reference.notes {
        let actual = wallet.note(commitment).unwrap();
        assert_eq!(actual.value, expected.value);
        assert_eq!(actual.nullifier, expected.nullifier);
        assert_eq!(actual.origin, expected.origin);
        assert_eq!(actual.created_height, expected.created_height);
    }
    let tip = wallet.tip_height().unwrap();
    let mut balances = gram_wallet::WalletBalances::default();
    for (commitment, note) in &reference.notes {
        let status = reference.status(note, tip, threshold);
        assert_eq!(
            wallet.note_status(commitment),
            Some(status),
            "status for note {commitment:?}"
        );
        let value = note.value as u128;
        match status {
            NoteStatus::Spent { .. } => {}
            NoteStatus::Spendable => {
                balances.total += value;
                balances.mature += value;
                balances.spendable += value;
            }
            NoteStatus::Unconfirmed { .. } => {
                balances.total += value;
                balances.unconfirmed += value;
            }
            NoteStatus::ImmatureCoinbase { .. } => {
                balances.total += value;
                balances.immature += value;
            }
            NoteStatus::Reserved { .. } => unreachable!("oracle has no pending spends"),
        }
    }
    assert_eq!(wallet.balances(), balances);
    for (index, leaf) in reference.log.iter().enumerate() {
        let expected_path = reference.tree.path(index as u64);
        assert_eq!(
            wallet.commitment_path(index as u64),
            Some(expected_path),
            "path {index}"
        );
        assert_eq!(
            path_root_v1(&keys.g_pool1, leaf, index as u32, &expected_path).unwrap(),
            wallet.commitment_root()
        );
        if reference.notes.contains_key(leaf) {
            let witness = wallet.witness_for_note(leaf).unwrap();
            assert_eq!(witness.leaf_index, Some(index as u64));
            assert_eq!(witness.path, expected_path);
            assert_eq!(witness.root, wallet.commitment_root());
            assert_eq!(
                path_root_v1(
                    &keys.g_pool1,
                    leaf,
                    witness.leaf_index.unwrap() as u32,
                    &witness.path
                )
                .unwrap(),
                witness.root
            );
        }
    }
    for height in 0..=sc.height() {
        let record = wallet.scanned_height(height).unwrap();
        let body = sc.body(height);
        assert_eq!(record.height, height);
        assert_eq!(record.block_id, body.header.block_id());
        assert_eq!(record.parent_id, body.header.parent_block_id);
        assert_eq!(record.commitments, reference.by_height[height as usize]);
        assert_eq!(record.created_notes, reference.created_by_height[height as usize]);
        assert_eq!(record.commitment_root, reference.roots[height as usize]);
        assert_eq!(record.commitment_count, reference.log[..reference.by_height[..=height as usize].iter().map(|v| v.len()).sum::<usize>()].len() as u64);
        let mut nfs = Vec::new();
        let mut txids = Vec::new();
        for tx in &body.transactions {
            nfs.push(field_to_digest_v1(&tx.statement.nf[0]));
            nfs.push(field_to_digest_v1(&tx.statement.nf[1]));
            txids.push(tx.txid().unwrap());
        }
        assert_eq!(record.nullifiers, nfs);
        assert_eq!(record.txids, txids);
    }
}

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
    fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.below(denominator) < numerator
    }
}

struct Candidate {
    nullifier: DigestV1,
}

fn candidates_from(reference: &RefModel, excluded_height: Option<u64>) -> Vec<Candidate> {
    reference
        .notes
        .values()
        .filter(|note| !reference.spent.contains_key(&note.nullifier))
        .filter(|note| Some(note.created_height) != excluded_height)
        .map(|note| Candidate {
            nullifier: note.nullifier,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn random_grow(
    sc: &mut SChain,
    wallet: &mut PowWallet,
    keys: &WalletKeys,
    foreign: &WalletKeys,
    prover: &dyn TxProver,
    rng: &mut Rng,
    blocks: u64,
    mut candidates: Vec<Candidate>,
    allow_spends: bool,
    seed_base: u64,
) {
    let mut used: BTreeSet<DigestV1> = BTreeSet::new();
    for index in 0..blocks {
        let height = sc.height() + 1;
        let seed = seed_base + height;
        let anchor = wallet.commitment_root();
        let mut txs = Vec::new();
        if allow_spends && rng.chance(1, 2) {
            candidates.retain(|candidate| !used.contains(&candidate.nullifier));
            if !candidates.is_empty() {
                let chosen = candidates.remove(rng.below(candidates.len() as u64) as usize);
                used.insert(chosen.nullifier);
                txs.push(foreign_spend_tx(
                    foreign,
                    &keys.g_pool1,
                    anchor,
                    chosen.nullifier,
                    1,
                    seed,
                ));
            }
        }
        if rng.chance(1, 4) && txs.is_empty() {
            let values = [100 + rng.below(500), 100 + rng.below(500)];
            txs.push(incoming_tx(
                keys,
                &keys.g_pool1,
                anchor,
                1,
                values,
                seed + 100_000,
                seed + 200_000,
            ));
        }
        let owned = rng.chance(1, 2);
        let coinbase = if owned {
            let values = if rng.chance(1, 2) {
                vec![50, 30]
            } else {
                vec![40]
            };
            coinbase_owned(keys, height, values, seed)
        } else {
            coinbase_foreign(foreign, height, seed)
        };
        let _ = index;
        let body = sc.append(coinbase, txs);
        wallet.scan_block(&body, prover).unwrap();
    }
}

#[test]
fn randomized_multibranch_wallet_oracle_and_variable_maturity() {
    let (chain, _g, keys) = keys_for(0x71);
    let foreign = WalletKeys::from_seed(chain, &[0x72; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut rng = Rng(0xA3C0_FEED_1234_5678);
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    wallet.scan_block(sc.body(0), &prover).unwrap();
    sc.append_simple(vec![
        owned_output(&keys, 100, 1, 0),
        owned_output(&keys, 60, 1, 1),
    ]);
    scan_from(&sc, &mut wallet, &prover, 1);
    let base_ref = RefModel::build(&sc, &keys);
    let candidates = candidates_from(&base_ref, None);
    random_grow(
        &mut sc,
        &mut wallet,
        &keys,
        &foreign,
        &prover,
        &mut rng,
        15,
        candidates,
        false,
        0x1111,
    );
    assert_eq!(sc.height(), 16);
    assert_v1_oracle(&wallet, &sc, &keys, 6);

    // Branch A grows from tip 16 with randomized spends.
    let reference = RefModel::build(&sc, &keys);
    random_grow(
        &mut sc,
        &mut wallet,
        &keys,
        &foreign,
        &prover,
        &mut rng,
        20,
        candidates_from(&reference, None),
        true,
        0x2222,
    );
    assert_eq!(sc.height(), 36);
    assert_v1_oracle(&wallet, &sc, &keys, 6);

    // Branch B: rollback to common 10 and grow 25 blocks.
    sc.truncate(10);
    let reference = RefModel::build(&sc, &keys);
    random_grow(
        &mut sc,
        &mut wallet,
        &keys,
        &foreign,
        &prover,
        &mut rng,
        25,
        candidates_from(&reference, None),
        true,
        0x3333,
    );
    assert_eq!(sc.height(), 35);
    assert_eq!(wallet.tip_height(), Some(35));
    assert_v1_oracle(&wallet, &sc, &keys, 6);

    // Branch C: rollback to common 5, put an owned two-output coinbase at
    // height 6, then grow across its maturity boundary (first spendable at
    // h_create + 105 = 111) with mixed foreign/owned coinbases.
    sc.truncate(5);
    sc.append_simple(vec![
        owned_output(&keys, 700, 0xC001, 0),
        owned_output(&keys, 300, 0xC001, 1),
    ]);
    scan_from(&sc, &mut wallet, &prover, 6);
    assert_eq!(sc.height(), 6);
    let reference = RefModel::build(&sc, &keys);
    random_grow(
        &mut sc,
        &mut wallet,
        &keys,
        &foreign,
        &prover,
        &mut rng,
        104,
        candidates_from(&reference, Some(6)),
        true,
        0x4444,
    );
    assert_eq!(sc.height(), 110);
    let coinbase_note = wallet
        .notes()
        .find(|note| note.origin == NoteOrigin::Coinbase && note.created_height == 6 && note.value == 700)
        .unwrap()
        .commitment;
    assert!(matches!(
        wallet.note_status(&coinbase_note).unwrap(),
        NoteStatus::ImmatureCoinbase {
            activation_height: 106,
            activation_confirmations: 5,
            ..
        }
    ));
    assert_v1_oracle(&wallet, &sc, &keys, 6);
    sc.append_simple(vec![foreign_output(&foreign, 1, 0x5151, 0)]);
    scan_from(&sc, &mut wallet, &prover, 111);
    assert_eq!(wallet.note_status(&coinbase_note), Some(NoteStatus::Spendable));
    assert_v1_oracle(&wallet, &sc, &keys, 6);
}

#[test]
fn anchor_window_wraparound_reproofs_pending_synthetic() {
    let (chain, _g, keys) = keys_for(0x73);
    let foreign = WalletKeys::from_seed(chain, &[0x74; 32], 0).unwrap();
    let prover = MockProver::new();
    let mut sc = SChain::new(chain);
    let mut wallet = fresh_wallet(&chain, &keys, 6);
    mine_owned_base(&mut sc, &mut wallet, &keys, &foreign, &prover, 106, vec![100, 60]);
    let note_a = wallet.notes().find(|note| note.value == 100).unwrap().commitment;
    let note_b = wallet.notes().find(|note| note.value == 60).unwrap().commitment;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    let old_txid = pending.txid;
    let old_proof = pending.tx.proof.clone();
    let old_anchor = pending.anchor_root;
    assert_eq!(pending.anchor_height, 106);
    assert_eq!(prover.calls(), 1);

    let mut reproof = None;
    for height in 107..=2106u64 {
        sc.append_simple(vec![foreign_output(&foreign, 1, height, 0)]);
        let outcome = wallet.scan_block(sc.body(height), &prover).unwrap();
        if height < 2106 {
            assert_eq!(wallet.pending(&old_txid).unwrap().status, PendingStatus::Pending);
            assert_eq!(wallet.pending(&old_txid).unwrap().anchor_height, 106);
            assert_eq!(prover.calls(), 1, "no premature reproof at {height}");
        } else {
            reproof = outcome.events.iter().find_map(|event| match event {
                WalletEvent::PendingReproved {
                    old_txid: old,
                    new_txid,
                    anchor_root,
                    anchor_height,
                } if *old == old_txid => Some((*new_txid, *anchor_root, *anchor_height)),
                _ => None,
            });
        }
    }
    let (new_txid, new_anchor, new_height) = reproof.expect("anchor wrap must reprove");
    assert_eq!(prover.calls(), 2);
    assert_eq!(new_height, 2106);
    assert_eq!(new_anchor, wallet.commitment_root_at(2106).unwrap());
    assert!(wallet.pending(&old_txid).is_none());
    let current = wallet.pending(&new_txid).unwrap().clone();
    assert_eq!(current.status, PendingStatus::Pending);
    assert_eq!(current.anchor_height, 2106);
    assert_ne!(current.anchor_root, old_anchor);
    assert_ne!(current.tx.proof, old_proof);
    assert_eq!(current.lineage, vec![old_txid]);
    assert_eq!(current.reproof_count, 1);
    // The replacement confirms at 2107 against the new canonical anchor.
    let body = sc.append(coinbase_foreign(&foreign, 2107, 0x7778), vec![current.tx.clone()]);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 2107 } if *txid == new_txid
    )));
}

// ---------------------------------------------------------------------------
// 7. Real proof wallet <-> storage E2E (Normal, then real TurnstileExit)
// ---------------------------------------------------------------------------

#[test]
fn real_proof_wallet_storage_e2e() {
    use gram_storage::{empty_state_root, BlockTemplate, RealProofV1Verifier, Storage, ValidationMode};
    let chain = chain_id();
    let keys = WalletKeys::from_seed(chain, &[0xDD; 32], 0).unwrap();
    let g_pool1 = keys.g_pool1;
    let foreign = WalletKeys::from_seed(chain, &[0xEE; 32], 0).unwrap();
    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-real.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut st = Storage::open_with_mode(
        &path,
        chain,
        Some(empty_state_root(&chain)),
        ValidationMode::SkipPow,
    )
    .unwrap();
    let genesis_header = Header::new(
        chain,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&chain),
        gram_pow::tx_merkle_root(&[]),
    );
    st.initialize_genesis_with_time(&genesis_header, 0, GENESIS_TIME)
        .unwrap();
    let mut wallet = PowWallet::new(chain, keys.clone()).unwrap();
    let prover = RealSpendProverV1;
    let mut ts = GENESIS_TIME;

    let make_coinbase = |height: u64, fees: u64, owned: bool, seed: u64| -> CoinbaseV1 {
        let outputs = if owned {
            vec![
                owned_output(&keys, 100, seed, 0),
                owned_output(&keys, 60, seed, 1),
            ]
        } else {
            vec![foreign_output(&foreign, 1, seed, 0)]
        };
        CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: fees,
            outputs,
        }
    };
    let genesis = BlockBody::genesis(genesis_header);
    let outcome = wallet.scan_block(&genesis, &prover).unwrap();
    assert_eq!(outcome.height, 0);

    let mut bodies: Vec<BlockBody> = vec![genesis];
    // Height 1 mints two owned notes (under-minted 100 + 60); heights 2..=106
    // are foreign coinbase-only blocks. Height 101 activates height 1.
    let body1 = {
        ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: make_coinbase(1, 0, true, 10),
                transactions: Vec::new(),
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        wallet.scan_block(&body, &prover).unwrap();
        bodies.push(body.clone());
        body
    };
    let _ = body1;
    for height in 2..=106u64 {
        ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: make_coinbase(height, 0, false, 10 + height),
                transactions: Vec::new(),
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        wallet.scan_block(&body, &prover).unwrap();
        bodies.push(body.clone());
    }
    assert_eq!(wallet.tip_height(), Some(106));
    assert_eq!(wallet.spendable_balance(), 160);
    let note_ids: Vec<DigestV1> = wallet.notes().map(|note| note.commitment).collect();
    assert_eq!(note_ids.len(), 2);
    let (note_a, note_b) = (note_ids[0], note_ids[1]);
    assert_eq!(wallet.commitment_root(), st.state().unwrap().commitment_root);
    assert_eq!(
        wallet.commitment_log().len() as u64,
        st.state().unwrap().commitment_leaf_count
    );
    for index in 0..wallet.commitment_log().len() as u64 {
        assert_eq!(st.commitment_leaf(index).unwrap(), Some(wallet.commitment_log()[index as usize]));
        assert_eq!(
            st.commitment_path(index).unwrap().unwrap(),
            wallet.commitment_path(index).unwrap()
        );
    }

    // --- Real Normal proof: 2-real inputs, 2 outputs, fee 7. ----------------
    let pending = wallet
        .create_normal_spend(
            &prover,
            [SpendInputV1::Note(note_a), SpendInputV1::Note(note_b)],
            [
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 80,
                },
                NormalOutputV1 {
                    recipient: keys.bundle(),
                    value: 73,
                },
            ],
            7,
        )
        .unwrap();
    assert!(pending.tx.proof.len() > 1000, "real ProofV1 expected");
    assert!(pending.tx.proof.starts_with(b"GRAMV1P\0"));
    let normal_body = {
        let height = st.tip().unwrap().height + 1;
        ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: make_coinbase(height, 7, false, 500),
                transactions: vec![pending.tx.clone()],
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        wallet.scan_block(&body, &prover).unwrap();
        bodies.push(body.clone());
        body
    };
    assert_eq!(
        wallet.pending(&pending.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 107,
            block_id: normal_body.header.block_id()
        }
    );
    assert_eq!(wallet.note_status(&note_a).unwrap(), NoteStatus::Spent {
        spend_height: 107,
        nullifier: pending.inputs[0].nullifier
    });
    assert!(st.is_nullifier_spent(&pending.inputs[0].nullifier).unwrap());
    assert!(st.is_proof_verified(&pending.txid).unwrap());
    assert_eq!(wallet.commitment_root(), st.state().unwrap().commitment_root);
    assert_eq!(
        wallet.commitment_log().len() as u64,
        st.state().unwrap().commitment_leaf_count
    );
    for index in 0..wallet.commitment_log().len() as u64 {
        assert_eq!(st.commitment_leaf(index).unwrap(), Some(wallet.commitment_log()[index as usize]));
        assert_eq!(
            st.commitment_path(index).unwrap().unwrap(),
            wallet.commitment_path(index).unwrap()
        );
    }
    // New receipt notes are unconfirmed (created at 107, tip 107).
    assert_eq!(wallet.unconfirmed_balance(), 153);
    assert_eq!(wallet.spendable_balance(), 0);

    // Mature the two receipt notes to tip 112 (6 confirmations).
    for height in 108..=112u64 {
        ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: make_coinbase(height, 0, false, 700 + height),
                transactions: Vec::new(),
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        wallet.scan_block(&body, &prover).unwrap();
        bodies.push(body.clone());
    }
    let receipt_ids: Vec<DigestV1> = wallet
        .notes()
        .filter(|note| note.created_height == 107)
        .map(|note| note.commitment)
        .collect();
    assert_eq!(receipt_ids.len(), 2);
    assert_eq!(wallet.spendable_balance(), 153);

    // --- Real TurnstileExit proof for the two receipt notes. ----------------
    let openings = [
        ExitOpeningV1 {
            value: 80,
            pk: foreign.pk,
            rho: digest_words(0x1234, 0),
            rcm: digest_words(0x1234, 1),
        },
        ExitOpeningV1 {
            value: 66,
            pk: foreign.pk,
            rho: digest_words(0x1234, 2),
            rcm: digest_words(0x1234, 3),
        },
    ];
    let exit = wallet
        .create_turnstile_exit(
            &prover,
            [
                SpendInputV1::Note(receipt_ids[0]),
                SpendInputV1::Note(receipt_ids[1]),
            ],
            openings.clone(),
            7,
        )
        .unwrap();
    assert!(exit.tx.proof.len() > 1000);
    assert_eq!(exit.tx.ct0[..16], EXIT_CT_MAGIC_V1);
    assert!(exit.tx.ct1.iter().all(|byte| *byte == 0));
    let exit_body = {
        let height = st.tip().unwrap().height + 1;
        ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: make_coinbase(height, 7, false, 800),
                transactions: vec![exit.tx.clone()],
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        wallet.scan_block(&body, &prover).unwrap();
        bodies.push(body.clone());
        body
    };
    assert_eq!(
        wallet.pending(&exit.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 113,
            block_id: exit_body.header.block_id()
        }
    );
    let record = wallet.exit_record(&exit.txid).unwrap();
    assert_eq!(record.exit_value, 146);
    assert_eq!(record.openings, openings);
    let claim = st.exit_claim(&exit.txid).unwrap().unwrap();
    assert_eq!(claim.exit_value, 146);
    assert_eq!(claim.height, 113);
    assert!(st.exit_claim_txids().unwrap().contains(&exit.txid));
    // Exit outputs are never pool_v1 commitment leaves.
    for opening in &openings {
        let cm = note_commitment_v1(
            &g_pool1,
            opening.value,
            &opening.pk,
            &opening.rho,
            &opening.rcm,
        )
        .unwrap();
        assert!(!wallet.commitment_log().contains(&cm));
        assert!(!st.spent_nullifiers().unwrap().contains(&cm)); // sanity: not a nullifier
    }
    assert_eq!(wallet.commitment_root(), st.state().unwrap().commitment_root);
    assert_eq!(
        wallet.commitment_log().len() as u64,
        st.state().unwrap().commitment_leaf_count
    );
    let _ = RealProofV1Verifier;
    let _ = &bodies;
    let _ = foreign;
    let _ = std::fs::remove_file(&path);
}
