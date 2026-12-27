//! Phase V1-4 cross-subaddress watch-only + cold-sign REAL proof end-to-end.

use gram_crypto::{aes256_gcm_encrypt, ml_kem};
use gram_mempool::pool_v1::{
    Admission, ManualClock, Mempool as V1Mempool, MempoolConfig, RealMempoolVerifierV1,
};
use gram_mempool::RateKey;
use gram_pow::{
    encode_digest_v1, note_aead_aad_v1, note_commitment_v1, normal_ct_v1, subsidy_atoms,
    view_tag_v1, CoinbaseOutputV1, CoinbaseV1, CiphertextV1, DigestV1, Header, CT_V1_AEAD_RANGE,
    CT_V1_LEN, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{empty_state_root, BlockTemplate, Storage, ValidationMode};
use gram_types::{hash_tagged, Hash};
use gram_wallet::address::AddressV1;
use gram_wallet::coinselect::{select_coins_v1, CoinSelectionV1, FeeTier};
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, UnsignedSpendBundleV1,
    WatchOnlyWallet,
};
use gram_wallet::mnemonic::{
    birthday_week_from_height_v1, mnemonic_from_entropy_25_v1,
};
use gram_wallet::memo::{encode_note_plaintext_with_memo_v1, MemoV1, OutgoingRecordV1};
use gram_wallet::payment::{verify_payment_proof_v1, PaymentProofV1};
use gram_wallet::pow::{PowWallet, RealSpendProverV1};
use gram_wallet::{
    aead_key_nonce_v1, encrypt_note_v1, WalletError, WalletKeys,
};

fn chain_id() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn words(seed: u64, index: u8) -> [u32; 4] {
    let hash = hash_tagged("gram/v1/v14-e2e/words", &[&seed.to_le_bytes(), &[index]]);
    std::array::from_fn(|i| {
        u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap())
            % gram_pow::KOALA_BEAR_MODULUS
    })
}

fn build_ct_to(
    recipient: &WalletKeys,
    value: u64,
    rho: [u32; 4],
    rcm: [u32; 4],
    memo: &MemoV1,
    seed: [u8; 32],
) -> (CiphertextV1, [u8; 32], DigestV1) {
    let g_bytes = encode_digest_v1(&recipient.g_pool1).unwrap();
    let pt = encode_note_plaintext_with_memo_v1(value, &rho, &rcm, memo).unwrap();
    let (ct_kem, ss) = ml_kem::encapsulate(&recipient.bundle().ek_kem, &seed).unwrap();
    let tag = view_tag_v1(&ss, &g_bytes);
    let empty = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &ct_kem, &empty);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&ss, &g_bytes);
    let aead = aes256_gcm_encrypt(&key, &nonce, &pt, &aad).unwrap();
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    aead_bytes.copy_from_slice(&aead);
    let ct = normal_ct_v1(tag, &ct_kem, &aead_bytes);
    let cm = note_commitment_v1(&recipient.g_pool1, value, &recipient.pk, &rho, &rcm).unwrap();
    (ct, ss, cm)
}

#[test]
fn cold_sign_cross_subaddress_real_proof_mempool_storage_memo_payment_proof() {
    let chain = chain_id();
    let entropy = [0x3Cu8; 32];
    let week = birthday_week_from_height_v1(1_000_000);
    let phrase = mnemonic_from_entropy_25_v1(&entropy, week).unwrap();
    // The cold signer is derived from the 25-word phrase alone (no DB).
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    assert_eq!(signer.birthday_week(), week);
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let pk3 = signer.derive_pk_v1(3).unwrap();
    assert_ne!(pk0, pk3);
    let recipient = WalletKeys::from_seed(chain, &[0xC1; 32], 0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF1; 32], 0).unwrap();
    let g = signer.g_pool1();

    // Watch-only wallet from FullViewKey has no sk and owns both subaddresses.
    let real_view = signer.full_view_key_v1(4).unwrap();
    let mut watch = WatchOnlyWallet::from_full_view_key(real_view);
    assert_eq!(watch.owns_pk(&pk0), Some(0));
    assert_eq!(watch.owns_pk(&pk3), Some(3));
    assert!(watch.owns_pk(&recipient.pk).is_none());

    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-cold-e2e.redb", std::process::id()));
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
    let mut ts = GENESIS_TIME;
    let seal = |st: &mut Storage,
                ts: &mut u64,
                coinbase: CoinbaseV1,
                txs: Vec<gram_storage::BlockTransaction>| {
        *ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: *ts,
                nonce: 0,
                coinbase,
                transactions: txs,
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        body
    };
    let foreign_cb = |height: u64, fees: u64, seed: u64| CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: fees,
        outputs: vec![CoinbaseOutputV1 {
            value: 1,
            pk: foreign.pk,
            rho: words(seed, 0),
            rcm: words(seed, 1),
        }],
    };
    let rho0 = words(0x5000, 0);
    let rcm0 = words(0x5000, 1);
    let rho3 = words(0x5000, 2);
    let rcm3 = words(0x5000, 3);
    let coinbase1 = CoinbaseV1 {
        version: 1,
        height: 1,
        subsidy: subsidy_atoms(1),
        fees_total: 0,
        outputs: vec![
            CoinbaseOutputV1 {
                value: 100_000,
                pk: pk0,
                rho: rho0,
                rcm: rcm0,
            },
            CoinbaseOutputV1 {
                value: 60_000,
                pk: pk3,
                rho: rho3,
                rcm: rcm3,
            },
        ],
    };
    seal(&mut st, &mut ts, coinbase1, Vec::new());
    for height in 2..=106u64 {
        seal(
            &mut st,
            &mut ts,
            foreign_cb(height, 0, 0x6000 + height),
            Vec::new(),
        );
    }
    let state = st.state().unwrap();
    assert_eq!(state.height, 106);
    let anchor_root = state.commitment_root;
    let cm0 = note_commitment_v1(&g, 100_000, &pk0, &rho0, &rcm0).unwrap();
    let cm3 = note_commitment_v1(&g, 60_000, &pk3, &rho3, &rcm3).unwrap();
    assert_eq!(st.commitment_leaf(0).unwrap(), Some(cm0));
    assert_eq!(st.commitment_leaf(1).unwrap(), Some(cm3));
    let path0 = st.commitment_path(0).unwrap().unwrap();
    let path1 = st.commitment_path(1).unwrap().unwrap();
    // Full-chain watch-only scanner discovers both cross-subaddress coinbase
    // notes from the canonical chain and reports fragmentation.
    watch.scan_storage(&st).unwrap();
    assert_eq!(watch.notes.len(), 2);
    assert_eq!(watch.notes.iter().map(|note| note.idx).min(), Some(0));
    assert_eq!(watch.notes.iter().map(|note| note.idx).max(), Some(3));
    let candidates = watch.candidates_v1(6);
    assert_eq!(candidates.len(), 2);
    let fragmented = select_coins_v1(&candidates, 200_000, FeeTier::Standard).unwrap();
    match fragmented {
        CoinSelectionV1::Fragmented(balance) => {
            assert_eq!(balance.max_two_note_spendable, 160_000);
            assert_eq!(balance.total_spendable, 160_000);
            assert_eq!(balance.fee, 10_000);
            assert!(balance.recommended_consolidations >= 1);
        }
        other => panic!("expected fragmented watch-only balance, got {other:?}"),
    }
    let pos0 = [false; 32];
    let mut pos1 = [false; 32];
    pos1[0] = true;

    // Recipient output: real note + memo 0x01, with a known shared secret for
    // the later PaymentProof.
    let recipient_rho = words(0x5100, 0);
    let recipient_rcm = words(0x5100, 1);
    let (ct0, ss0, recipient_cm) = build_ct_to(
        &recipient,
        90_000,
        recipient_rho,
        recipient_rcm,
        &MemoV1::Utf8("cold payment memo".to_string()),
        [0x71; 32],
    );
    assert_eq!(
        recipient_cm,
        note_commitment_v1(&g, 90_000, &recipient.pk, &recipient_rho, &recipient_rcm).unwrap()
    );
    let change_rho = words(0x5100, 2);
    let change_rcm = words(0x5100, 3);
    let change_bundle = signer.address_bundle_v1(0).unwrap();
    let sender0 = signer.wallet_keys_v1(0).unwrap();
    let change_keys = sender0.clone();
    let outgoing = OutgoingRecordV1 {
        pk: recipient.pk,
        value: 90_000,
        rho: recipient_rho,
        rcm: recipient_rcm,
        sent_shared_secret: ss0,
        memo: b"cold payment memo".to_vec(),
    };
    let (ct1, _, change_cm) = build_ct_to(
        &change_keys,
        60_000,
        change_rho,
        change_rcm,
        &MemoV1::Outgoing(outgoing),
        [0x72; 32],
    );
    let _ = change_cm;

    let bundle = UnsignedSpendBundleV1 {
        g_pool1: g,
        anchor_root,
        height: 106,
        fee: FeeTier::Standard.fee(),
        inputs: vec![
            BundleInputV1 {
                is_dummy: false,
                subaddr: 0,
                value: 100_000,
                rho: rho0,
                rcm: rcm0,
                pos_bits: pos0,
                siblings: path0,
            },
            BundleInputV1 {
                is_dummy: false,
                subaddr: 3,
                value: 60_000,
                rho: rho3,
                rcm: rcm3,
                pos_bits: pos1,
                siblings: path1,
            },
        ],
        recipient: BundleRecipientV1 {
            pk: recipient.pk,
            value: 90_000,
            rho: recipient_rho,
            rcm: recipient_rcm,
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 60_000,
            rho: change_rho,
            rcm: change_rcm,
        },
        ct0,
        ct1,
        exit_openings: None,
    };
    let encoded = bundle.encode().unwrap();
    assert_eq!(UnsignedSpendBundleV1::decode(&encoded).unwrap(), bundle);
    let mut bad = encoded.clone();
    bad[20] ^= 1;
    assert_eq!(
        UnsignedSpendBundleV1::decode(&bad),
        Err(WalletError::InvalidColdBundle)
    );
    let mut hijack = bundle.clone();
    hijack.change.is_self = false; // value 60_000 -> anti-hijack must reject
    assert!(matches!(
        signer.inspect(&hijack),
        Err(WalletError::ColdSignRejected(_))
    ));
    let summary = signer.inspect(&bundle).unwrap();
    assert_eq!(summary.input_count, 2);
    assert_eq!(summary.input_subaddrs, vec![0, 3]);
    assert_eq!(summary.change_pk, pk0);
    assert_eq!(summary.change_value, 60_000);
    assert_eq!(summary.kind, gram_storage::TxKind::Normal);
    assert!(summary.change_is_safe());

    let prover = RealSpendProverV1;
    let signed = signer.sign(&bundle, &prover).unwrap();
    assert!(signed.transaction.proof.starts_with(b"GRAMV1P\0"));
    let txid = signed.txid().unwrap();
    let mut mempool = V1Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(1_000_000);
    let admission = mempool
        .submit_and_verify(
            signed.transaction.clone(),
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission, Admission::Accepted { txid: accepted } if accepted == txid));
    let template = mempool.template();
    assert_eq!(template.len(), 1);
    assert_eq!(template[0].txid().unwrap(), txid);
    let body107 = seal(
        &mut st,
        &mut ts,
        foreign_cb(107, FeeTier::Standard.fee(), 0x7001),
        template,
    );
    assert!(st.is_proof_verified(&txid).unwrap());

    // Recipient view: credits the real note and verifies the portable payment
    // proof (memo included), while tampering is rejected.
    let mut telemetry = gram_wallet::ScanTelemetry::default();
    let scanned = recipient
        .scan_output_v1(&recipient_cm, &bundle.ct0, &mut telemetry)
        .unwrap();
    assert_eq!(scanned.spendable.as_ref().unwrap().value, 90_000);
    assert_eq!(telemetry.plaintext_notes, 1);
    let proof = PaymentProofV1::new(
        &g,
        &txid,
        0,
        &recipient.pk,
        90_000,
        recipient_rho,
        recipient_rcm,
        ss0,
    )
    .unwrap();
    let verified =
        verify_payment_proof_v1(&proof, &g, &txid, &recipient.pk, &bundle.ct0).unwrap();
    assert_eq!(verified.value, 90_000);
    assert_eq!(verified.memo, b"cold payment memo");
    assert!(verify_payment_proof_v1(&proof, &g, &body107.header.block_id(), &recipient.pk, &bundle.ct0).is_err());

    // Sender recovery from the memo 0x02 change output: positive self change
    // is spendable + outgoing record; the sent payment's memo/value are intact.
    let mut telemetry = gram_wallet::ScanTelemetry::default();
    let change_scan = sender0
        .scan_output_v1(
            &note_commitment_v1(&g, 60_000, &pk0, &change_rho, &change_rcm).unwrap(),
            &bundle.ct1,
            &mut telemetry,
        )
        .unwrap();
    assert_eq!(change_scan.spendable.as_ref().unwrap().value, 60_000);
    let record = change_scan.outgoing.as_ref().unwrap();
    assert_eq!(record.pk, recipient.pk);
    assert_eq!(record.value, 90_000);
    assert_eq!(record.memo, b"cold payment memo");

    // Existing address codec works with a cold-derived pk.
    let _ = AddressV1 {
        network: gram_wallet::address::NetworkId::Mainnet,
        pk: pk0,
        ek: change_bundle.ek_kem,
    };
    let _ = (encrypt_note_v1, wallet_error_variant_for_compile_only);
}

fn wallet_error_variant_for_compile_only() {
    let _ = WalletError::ColdSignRejected(String::new());
}

#[test]
fn real_consolidation_from_storage_restored_mnemonic_to_self_mempool_storage() {
    let chain = chain_id();
    let entropy = [0x3Du8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let pk3 = signer.derive_pk_v1(3).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF4; 32], 0).unwrap();
    let dir = std::env::temp_dir().join("gram-wallet-v1-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("wallet-{}-real-consolidation.redb", std::process::id()));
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
    let mut ts = GENESIS_TIME;
    let seal = |st: &mut Storage,
                    ts: &mut u64,
                    coinbase: CoinbaseV1,
                    txs: Vec<gram_storage::BlockTransaction>| {
        *ts += 120;
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: *ts,
                nonce: 0,
                coinbase,
                transactions: txs,
            })
            .unwrap();
        st.connect_block(&body).unwrap();
        body
    };
    let foreign_cb = |height: u64, fees: u64, seed: u64| CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: fees,
        outputs: vec![CoinbaseOutputV1 {
            value: 1,
            pk: foreign.pk,
            rho: words(seed, 0),
            rcm: words(seed, 1),
        }],
    };
    let rho0 = words(0x7200, 0);
    let rcm0 = words(0x7200, 1);
    let rho3 = words(0x7200, 2);
    let rcm3 = words(0x7200, 3);
    seal(
        &mut st,
        &mut ts,
        CoinbaseV1 {
            version: 1,
            height: 1,
            subsidy: subsidy_atoms(1),
            fees_total: 0,
            outputs: vec![
                CoinbaseOutputV1 {
                    value: 100_000,
                    pk: pk0,
                    rho: rho0,
                    rcm: rcm0,
                },
                CoinbaseOutputV1 {
                    value: 60_000,
                    pk: pk3,
                    rho: rho3,
                    rcm: rcm3,
                },
            ],
        },
        Vec::new(),
    );
    for height in 2..=106u64 {
        seal(&mut st, &mut ts, foreign_cb(height, 0, 0x7300 + height), Vec::new());
    }

    // Actual `Storage` restore path from the 25-word phrase.
    let mut wallet =
        PowWallet::restore_from_mnemonic(&st, &phrase, "", 0, 4, None, 6).unwrap();
    assert_eq!(wallet.subaddress_keys_len(), 4);
    let mut idxs: Vec<u32> = wallet.notes().map(|note| note.subaddr_idx).collect();
    idxs.sort_unstable();
    assert_eq!(idxs, vec![0, 3]);
    assert_eq!(wallet.spendable_balance(), 160_000);

    let mut watch = WatchOnlyWallet::from_full_view_key(signer.full_view_key_v1(4).unwrap());
    watch.scan_storage(&st).unwrap();
    assert_eq!(watch.notes.len(), 2);
    assert_eq!(watch.notes.iter().map(|n| n.idx).min(), Some(0));
    assert_eq!(watch.notes.iter().map(|n| n.idx).max(), Some(3));
    let candidates = watch.candidates_v1(6);
    assert_eq!(candidates.len(), 2);
    match select_coins_v1(&candidates, 200_000, FeeTier::Standard).unwrap() {
        CoinSelectionV1::Fragmented(balance) => {
            assert_eq!(balance.max_two_note_spendable, 160_000);
            assert_eq!(balance.total_spendable, 160_000);
            assert_eq!(balance.fee, 10_000);
            assert!(balance.recommended_consolidations >= 1);
        }
        other => panic!("expected fragmented watch-only balance, got {other:?}"),
    }

    // Actual consolidated self-spend, REAL proof.
    let prover = RealSpendProverV1;
    let pending = wallet
        .build_consolidation_tx(&prover, FeeTier::Standard)
        .unwrap()
        .unwrap();
    assert_eq!(pending.fee, 10_000);
    assert_eq!(pending.inputs.iter().filter(|input| !input.is_dummy).count(), 2);
    let mut values: Vec<u64> = pending.inputs.iter().map(|input| input.value).collect();
    values.sort_unstable();
    assert_eq!(values, vec![60_000, 100_000]);
    assert!(matches!(pending.tx.kind().unwrap(), gram_storage::TxKind::Normal));
    let txid = pending.tx.txid().unwrap();
    let tx = pending.tx.clone();

    let mut mempool = V1Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(2_000_000);
    let admission = mempool
        .submit_and_verify(
            tx,
            &st,
            RateKey::anonymous(),
            &clock,
            &RealMempoolVerifierV1,
        )
        .unwrap();
    assert!(matches!(admission, Admission::Accepted { txid: accepted } if accepted == txid));
    let template = mempool.template();
    assert_eq!(template.len(), 1);
    let body107 = seal(
        &mut st,
        &mut ts,
        foreign_cb(107, FeeTier::Standard.fee(), 0x7401),
        template,
    );
    assert!(st.is_proof_verified(&txid).unwrap());
    wallet.scan_block(&body107, &prover).unwrap();
    assert!(matches!(
        wallet.pending(&txid).unwrap().status,
        gram_wallet::pow::PendingStatus::Confirmed { height: 107, .. }
    ));
    // Two 75,000 self notes are created; at tip 107 they are still unconfirmed.
    assert_eq!(wallet.notes().filter(|note| note.value == 75_000).count(), 2);
    assert_eq!(wallet.balances().unconfirmed, 150_000);
}
