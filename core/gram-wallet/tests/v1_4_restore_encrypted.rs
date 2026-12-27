//! V1-4 restore, encrypted PowWallet persistence, payment export and
//! consolidation tests (mock relation prover; real proof path covered by
//! `v1_4_cold_e2e` and existing real wallet tests).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use gram_circuit_v1::native::relation_v1;
use gram_crypto::{aes256_gcm_encrypt, ml_kem};
use gram_pow::{
    encode_digest_v1, note_aead_aad_v1, note_commitment_v1, normal_ct_v1, subsidy_atoms,
    view_tag_v1, CoinbaseOutputV1, CoinbaseV1, ExitOpeningV1, Header,
    CT_V1_AEAD_RANGE, CT_V1_LEN, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{BlockBody, BlockTransaction, TxKind};
use gram_types::{hash_tagged, Hash};
use gram_wallet::coinselect::{select_coins_v1, CoinSelectionV1, FeeTier};
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, UnsignedSpendBundleV1,
    WatchOnlyWallet,
};
use gram_wallet::mnemonic::mnemonic_from_entropy_25_v1;
use gram_wallet::memo::{encode_note_plaintext_with_memo_v1, MemoV1, OutgoingRecordV1};
use gram_wallet::payment::verify_payment_proof_v1;
use gram_wallet::pow::{
    statement_and_witness_v1, NoteStatus, PowWallet, PowWalletError, RealSpendProverV1,
    TxProveRequestV1, TxProver,
};
use gram_wallet::{aead_key_nonce_v1, WalletError, WalletKeys};
use redb::{Database, TableDefinition};

const SNAPSHOT_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("gram-wallet/v1/pow_state");

fn chain_id() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn sh(tag: &str, seed: u64, index: u8) -> Hash {
    hash_tagged(tag, &[&seed.to_le_bytes(), &[index]])
}

fn words(seed: u64, index: u8) -> [u32; 4] {
    let hash = sh("gram/v1/v14-restore/words", seed, index);
    std::array::from_fn(|i| {
        u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap())
            % gram_pow::KOALA_BEAR_MODULUS
    })
}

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
    fn prove(
        &self,
        request: &TxProveRequestV1,
    ) -> Result<BlockTransaction, PowWalletError> {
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

struct SChain {
    chain: Hash,
    blocks: Vec<BlockBody>,
    salt: u64,
}
impl SChain {
    fn new(chain: Hash) -> Self {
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
            blocks: vec![BlockBody::genesis(header)],
            salt: 0,
        }
    }
    fn append(
        &mut self,
        mut coinbase: CoinbaseV1,
        transactions: Vec<BlockTransaction>,
    ) -> BlockBody {
        let height = self.blocks.len() as u64;
        assert_eq!(coinbase.height, height);
        coinbase.fees_total = transactions.iter().map(|tx| tx.statement.fee).sum();
        coinbase.subsidy = subsidy_atoms(height);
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
    fn append_simple(&mut self, outputs: Vec<CoinbaseOutputV1>) -> BlockBody {
        let height = self.blocks.len() as u64;
        self.append(
            CoinbaseV1 {
                version: 1,
                height,
                subsidy: subsidy_atoms(height),
                fees_total: 0,
                outputs,
            },
            Vec::new(),
        )
    }
}

fn coinbase_foreign(foreign: &WalletKeys, height: u64, seed: u64) -> CoinbaseV1 {
    CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value: 1,
            pk: foreign.pk,
            rho: words(seed, 0),
            rcm: words(seed, 1),
        }],
    }
}

fn build_ct_to(
    recipient: &WalletKeys,
    value: u64,
    rho: [u32; 4],
    rcm: [u32; 4],
    memo: &MemoV1,
    seed: [u8; 32],
) -> ([u8; CT_V1_LEN], [u8; 32]) {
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
    (normal_ct_v1(tag, &ct_kem, &aead_bytes), ss)
}

fn pos_bits(index: u64) -> [bool; 32] {
    std::array::from_fn(|level| ((index >> level) & 1) != 0)
}

fn write_snapshot(path: &Path, bytes: &[u8]) {
    let db = Database::open(path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut table = txn.open_table(SNAPSHOT_TABLE).unwrap();
        table.insert(b"state".as_slice(), bytes).unwrap();
    }
    txn.commit().unwrap();
}

#[test]
fn restore_from_25_seed_payments_change_positive_zero_export_and_consolidation() {
    let chain = chain_id();
    let entropy = [0x4Du8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let pk3 = signer.derive_pk_v1(3).unwrap();
    let g = signer.g_pool1();
    let recipient = WalletKeys::from_seed(chain, &[0xC2; 32], 0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF2; 32], 0).unwrap();

    let mut sc = SChain::new(chain);
    let rho0 = words(0x6000, 0);
    let rcm0 = words(0x6000, 1);
    let rho3 = words(0x6000, 2);
    let rcm3 = words(0x6000, 3);
    sc.append_simple(vec![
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
    ]);
    for height in 2..=106u64 {
        let cb = coinbase_foreign(&foreign, height, 0x7000 + height);
        sc.append_simple(cb.outputs);
    }

    // 25-seed restore with gap 4 recovers both subaddress notes at tip 106.
    let restored = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 4, None, 6,
    )
    .unwrap();
    assert_eq!(restored.subaddress_keys_len(), 4);
    assert_eq!(restored.subaddress_key(3).unwrap().pk, pk3);
    let mut idxs: Vec<u32> = restored.notes().map(|note| note.subaddr_idx).collect();
    idxs.sort_unstable();
    assert_eq!(idxs, vec![0, 3]);
    let mut vals: Vec<u64> = restored.notes().map(|note| note.value).collect();
    vals.sort_unstable();
    assert_eq!(vals, vec![60_000, 100_000]);
    assert_eq!(restored.spendable_balance(), 160_000);

    // Watch-only full-chain scanner detects the two cross-subaddress notes and
    // reports fragmentation for a target above two-note spendable capacity.
    let mut watch = WatchOnlyWallet::from_full_view_key(signer.full_view_key_v1(4).unwrap());
    let mut t = gram_wallet::ScanTelemetry::default();
    for body in &sc.blocks {
        watch.scan_block(body, &mut t).unwrap();
    }
    assert_eq!(watch.notes.len(), 2);
    assert_eq!(watch.notes.iter().map(|n| n.idx).min(), Some(0));
    assert_eq!(watch.notes.iter().map(|n| n.idx).max(), Some(3));
    assert_eq!(watch.tip_height, 106);
    let cands = watch.candidates_v1(6);
    assert_eq!(cands.len(), 2);
    let frag = select_coins_v1(&cands, 200_000, FeeTier::Standard).unwrap();
    match frag {
        CoinSelectionV1::Fragmented(balance) => {
            assert_eq!(balance.max_two_note_spendable, 160_000);
            assert_eq!(balance.total_spendable, 160_000);
            assert_eq!(balance.fee, 10_000);
            assert!(balance.recommended_consolidations >= 1);
        }
        other => panic!("expected watch-only fragmentation, got {other:?}"),
    }

    // Consolidation: at tip 105 notes are not yet mature -> None. At tip106
    // both are Spendable; build_consolidation_tx emits a real signed
    // BlockTransaction (relation-checked mock prover) to self and reserves both.
    let immature = PowWallet::restore_from_mnemonic_blocks(
        chain,
        &sc.blocks[..=105],
        &phrase,
        "",
        0,
        4,
        None,
        6,
    )
    .unwrap();
    let mut cw = immature;
    let mock = MockProver::new();
    assert!(cw.build_consolidation_tx(&mock, FeeTier::Standard).unwrap().is_none());
    assert_eq!(mock.calls(), 0);
    let mut cw2 = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 4, None, 6,
    )
    .unwrap();
    let pending = cw2
        .build_consolidation_tx(&mock, FeeTier::Standard)
        .unwrap()
        .unwrap();
    assert_eq!(mock.calls(), 1);
    assert_eq!(pending.fee, 10_000);
    assert!(matches!(pending.tx.kind().unwrap(), TxKind::Normal));
    assert_eq!(pending.tx.statement.fee, 10_000);
    let outputs_total: u64 = pending.tx.statement.cm_out.len() as u64; // 2 outputs
    assert_eq!(outputs_total, 2);
    let txid = pending.tx.txid().unwrap();
    for input in pending.inputs.iter() {
        assert!(!input.is_dummy);
        assert!(matches!(
            cw2.note_status(&input.note),
            Some(NoteStatus::Reserved { txid: reserved }) if reserved == txid
        ));
    }
    assert!(cw2.build_consolidation_tx(&mock, FeeTier::Standard).unwrap().is_none());

    // First payment: spend idx0 + idx3, positive change 40k to idx0.
    let path0 = restored.commitment_path(0).unwrap();
    let path1 = restored.commitment_path(1).unwrap();
    let anchor106 = restored.commitment_root();
    let rrho1 = words(0x6100, 0);
    let rrcm1 = words(0x6100, 1);
    let (ct0_107, ss1) = build_ct_to(
        &recipient,
        110_000,
        rrho1,
        rrcm1,
        &MemoV1::Utf8("first memo".into()),
        [0x11; 32],
    );
    let crho1 = words(0x6100, 2);
    let crcm1 = words(0x6100, 3);
    let sender0 = signer.wallet_keys_v1(0).unwrap();
    let rec1 = OutgoingRecordV1 {
        pk: recipient.pk,
        value: 110_000,
        rho: rrho1,
        rcm: rrcm1,
        sent_shared_secret: ss1,
        memo: b"first memo".to_vec(),
    };
    let (ct1_107, _) = build_ct_to(
        &sender0,
        40_000,
        crho1,
        crcm1,
        &MemoV1::Outgoing(rec1),
        [0x12; 32],
    );
    let bundle107 = UnsignedSpendBundleV1 {
        g_pool1: g,
        anchor_root: anchor106,
        height: 106,
        fee: 10_000,
        inputs: vec![
            BundleInputV1 {
                is_dummy: false,
                subaddr: 0,
                value: 100_000,
                rho: rho0,
                rcm: rcm0,
                pos_bits: pos_bits(0),
                siblings: path0,
            },
            BundleInputV1 {
                is_dummy: false,
                subaddr: 3,
                value: 60_000,
                rho: rho3,
                rcm: rcm3,
                pos_bits: pos_bits(1),
                siblings: path1,
            },
        ],
        recipient: BundleRecipientV1 {
            pk: recipient.pk,
            value: 110_000,
            rho: rrho1,
            rcm: rrcm1,
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 40_000,
            rho: crho1,
            rcm: crcm1,
        },
        ct0: ct0_107,
        ct1: ct1_107,
        exit_openings: None,
    };
    let mock = MockProver::new();
    let signed107 = signer.sign_with_prover(&bundle107, &mock).unwrap();
    let txid107 = signed107.txid().unwrap();
    let tx107 = signed107.transaction;
    sc.append(
        CoinbaseV1 {
            version: 1,
            height: 107,
            subsidy: subsidy_atoms(107),
            fees_total: 10_000,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: foreign.pk,
                rho: words(0x6200, 0),
                rcm: words(0x6200, 1),
            }],
        },
        vec![tx107.clone()],
    );
    for height in 108..=112u64 {
        sc.append(coinbase_foreign(&foreign, height, 0x6200 + height), Vec::new());
    }

    // Restore at tip112: change note 40k is confirmed/spendable and payment
    // history has tx107 from memo02.
    let at112 = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 4, None, 6,
    )
    .unwrap();
    let cm_change = note_commitment_v1(&g, 40_000, &pk0, &crho1, &crcm1).unwrap();
    let change_idx = at112
        .commitment_log()
        .iter()
        .position(|cm| *cm == cm_change)
        .unwrap() as u64;
    assert_eq!(at112.payment_for_txid(&txid107).unwrap().record.value, 110_000);
    let proof107 = at112.export_payment_proof(&txid107).unwrap();
    let v107 = verify_payment_proof_v1(
        &proof107,
        &g,
        &txid107,
        &recipient.pk,
        &ct0_107,
    )
    .unwrap();
    assert_eq!(v107.value, 110_000);
    assert_eq!(v107.memo, b"first memo");

    // Second payment: one real input + auto fresh zero dummy; change == 0.
    let rrho2 = words(0x6300, 0);
    let rrcm2 = words(0x6300, 1);
    let (ct0_113, ss2) = build_ct_to(
        &recipient,
        30_000,
        rrho2,
        rrcm2,
        &MemoV1::Utf8("second memo".into()),
        [0x21; 32],
    );
    let crho2 = words(0x6300, 2);
    let crcm2 = words(0x6300, 3);
    let rec2 = OutgoingRecordV1 {
        pk: recipient.pk,
        value: 30_000,
        rho: rrho2,
        rcm: rrcm2,
        sent_shared_secret: ss2,
        memo: b"second memo".to_vec(),
    };
    let (ct1_113, _) = build_ct_to(
        &sender0,
        0,
        crho2,
        crcm2,
        &MemoV1::Outgoing(rec2),
        [0x22; 32],
    );
    let bundle113 = UnsignedSpendBundleV1 {
        g_pool1: g,
        anchor_root: at112.commitment_root(),
        height: 112,
        fee: 10_000,
        inputs: vec![BundleInputV1 {
            is_dummy: false,
            subaddr: 0,
            value: 40_000,
            rho: crho1,
            rcm: crcm1,
            pos_bits: pos_bits(change_idx),
            siblings: at112.commitment_path(change_idx).unwrap(),
        }],
        recipient: BundleRecipientV1 {
            pk: recipient.pk,
            value: 30_000,
            rho: rrho2,
            rcm: rrcm2,
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 0,
            rho: crho2,
            rcm: crcm2,
        },
        ct0: ct0_113,
        ct1: ct1_113,
        exit_openings: None,
    };
    let mock = MockProver::new();
    let summary113 = signer.inspect(&bundle113).unwrap();
    assert_eq!(summary113.input_count, 1);
    assert_eq!(summary113.change_value, 0);
    assert_eq!(summary113.change_pk, pk0);
    let signed113 = signer.sign_with_prover(&bundle113, &mock).unwrap();
    assert_eq!(mock.calls(), 1);
    let txid113 = signed113.txid().unwrap();
    let tx113 = signed113.transaction;
    sc.append(
        CoinbaseV1 {
            version: 1,
            height: 113,
            subsidy: subsidy_atoms(113),
            fees_total: 10_000,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: foreign.pk,
                rho: words(0x6400, 0),
                rcm: words(0x6400, 1),
            }],
        },
        vec![tx113],
    );

    let final_wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 4, None, 6,
    )
    .unwrap();
    assert_eq!(final_wallet.payments().count(), 2);
    assert_eq!(final_wallet.spendable_notes().len(), 0);
    let zero_cm = note_commitment_v1(&g, 0, &pk0, &crho2, &crcm2).unwrap();
    assert!(final_wallet.note_status(&zero_cm).is_none());
    assert!(final_wallet.notes().all(|note| note.value > 0));
    let mut all_subaddrs: Vec<u32> = final_wallet.notes().map(|note| note.subaddr_idx).collect();
    all_subaddrs.sort_unstable();
    all_subaddrs.dedup();
    assert_eq!(all_subaddrs, vec![0, 3]);
    let proof108 = final_wallet.export_payment_proof(&txid107).unwrap();
    let verified108 = verify_payment_proof_v1(
        &proof108, &g, &txid107, &recipient.pk, &ct0_107,
    )
    .unwrap();
    assert_eq!(verified108.value, 110_000);
    assert_eq!(verified108.memo, b"first memo");
    let proof113 = final_wallet.export_payment_proof(&txid113).unwrap();
    let verified113 = verify_payment_proof_v1(
        &proof113, &g, &txid113, &recipient.pk, &ct0_113,
    )
    .unwrap();
    assert_eq!(verified113.value, 30_000);
    assert_eq!(verified113.memo, b"second memo");
    let mut tampered = proof113.clone();
    tampered.value = 30_001;
    assert!(verify_payment_proof_v1(
        &tampered, &g, &txid113, &recipient.pk, &ct0_113
    )
    .is_err());
}

#[test]
fn encrypted_pow_wallet_persists_wrong_password_bitflips_and_fresh_nonces() {
    let chain = chain_id();
    let keys = WalletKeys::from_seed(chain, &[0x66; 32], 0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF3; 32], 0).unwrap();
    let mut sc = SChain::new(chain);
    let rho = words(0x6800, 0);
    let rcm = words(0x6800, 1);
    sc.append_simple(vec![CoinbaseOutputV1 {
        value: 500_000,
        pk: keys.pk,
        rho,
        rcm,
    }]);
    for height in 2..=4u64 {
        sc.append(coinbase_foreign(&foreign, height, 0x6900 + height), Vec::new());
    }
    let path = std::env::temp_dir().join(format!(
        "gram-wallet-v14-encrypted-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);

    let mut wallet = PowWallet::open_encrypted(&path, b"correct horse", chain, keys.clone()).unwrap();
    let snapshot0 = wallet.snapshot_bytes().unwrap().unwrap();
    assert_eq!(&snapshot0[..8], b"GRAMWLT1");
    assert_eq!(snapshot0[8], 1);
    let nonce0 = snapshot0[37..49].to_vec();
    for body in &sc.blocks {
        wallet.scan_block(body, &RealSpendProverV1).unwrap();
    }
    assert_eq!(wallet.total_balance(), 500_000);
    let snapshot1 = wallet.snapshot_bytes().unwrap().unwrap();
    assert_eq!(&snapshot1[..8], b"GRAMWLT1");
    assert_ne!(nonce0, snapshot1[37..49]);
    wallet.set_normal_confirmations(7).unwrap();
    let snapshot2 = wallet.snapshot_bytes().unwrap().unwrap();
    assert_ne!(snapshot1[37..49], snapshot2[37..49]);
    assert_ne!(snapshot1, snapshot2);
    drop(wallet);

    let reopened = PowWallet::open_encrypted_with_confirmations(
        &path,
        b"correct horse",
        chain,
        keys.clone(),
        7,
    )
    .unwrap();
    assert_eq!(reopened.normal_confirmations(), 7);
    assert_eq!(reopened.total_balance(), 500_000);
    assert_eq!(reopened.notes().count(), 1);
    drop(reopened);

    assert!(matches!(
        PowWallet::open_encrypted(&path, b"wrong password", chain, keys.clone()),
        Err(PowWalletError::Wallet(WalletError::DecryptionFailed))
    ));

    // Actual persisted envelope bitflip: ciphertext/tag byte -> clean failure.
    let mut tag_flip = snapshot2.clone();
    let last = tag_flip.len() - 1;
    tag_flip[last] ^= 0x01;
    write_snapshot(&path, &tag_flip);
    assert!(matches!(
        PowWallet::open_encrypted(&path, b"correct horse", chain, keys.clone()),
        Err(PowWalletError::Wallet(WalletError::DecryptionFailed))
    ));
    // Header magic bitflip -> corrupt state, no panic.
    let mut magic_flip = snapshot2.clone();
    magic_flip[0] ^= 0x01;
    write_snapshot(&path, &magic_flip);
    assert!(matches!(
        PowWallet::open_encrypted(&path, b"correct horse", chain, keys.clone()),
        Err(PowWalletError::Wallet(WalletError::CorruptState))
    ));
    // Restore the untouched envelope; correct password reopens.
    write_snapshot(&path, &snapshot2);
    let reopened = PowWallet::open_encrypted(&path, b"correct horse", chain, keys.clone()).unwrap();
    assert_eq!(reopened.total_balance(), 500_000);
}

#[test]
fn encrypted_multi_subaddress_restore_retains_all_keys_scan_and_spend_after_reopen() {
    let chain = chain_id();
    let entropy = [0x5Eu8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let pk3 = signer.derive_pk_v1(3).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF5; 32], 0).unwrap();
    let mut sc = SChain::new(chain);
    sc.append_simple(vec![
        CoinbaseOutputV1 {
            value: 100_000,
            pk: pk0,
            rho: words(0x7500, 0),
            rcm: words(0x7500, 1),
        },
        CoinbaseOutputV1 {
            value: 60_000,
            pk: pk3,
            rho: words(0x7500, 2),
            rcm: words(0x7500, 3),
        },
    ]);
    for height in 2..=106u64 {
        sc.append(coinbase_foreign(&foreign, height, 0x7600 + height), Vec::new());
    }
    let path = std::env::temp_dir().join(format!(
        "gram-wallet-v14-encrypted-multi-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let password = b"multi pass";

    // Restore all 4 subaddress keys and persist them inside the encrypted
    // snapshot in one step (scanned in memory, then sealed once).
    let wallet = PowWallet::restore_from_mnemonic_blocks_encrypted(
        &path,
        password,
        chain,
        &sc.blocks,
        &phrase,
        "",
        0,
        4,
        None,
        6,
    )
    .unwrap();
    assert_eq!(wallet.subaddress_keys_len(), 4);
    assert_eq!(wallet.subaddress_key(3).unwrap().pk, pk3);
    assert_eq!(wallet.spendable_balance(), 160_000);
    let snapshot = wallet.snapshot_bytes().unwrap().unwrap();
    assert_eq!(&snapshot[..8], b"GRAMWLT1");
    drop(wallet);

    // Reopen with ONLY the primary WalletKeys: all extra subaddress keys must
    // be restored from the authenticated snapshot.
    let primary = signer.wallet_keys_v1(0).unwrap();
    let mut reopened = PowWallet::open_encrypted(&path, password, chain, primary.clone()).unwrap();
    assert_eq!(reopened.subaddress_keys_len(), 4);
    assert_eq!(reopened.subaddress_key(3).unwrap().pk, pk3);
    assert_eq!(reopened.spendable_balance(), 160_000);
    assert_eq!(reopened.notes().count(), 2);

    // Scan another canonical block after reopen; the extra keys and state
    // survive the new encrypted persist.
    let block107 = sc.append(coinbase_foreign(&foreign, 107, 0x7701), Vec::new());
    reopened.scan_block(&block107, &RealSpendProverV1).unwrap();
    assert_eq!(reopened.spendable_balance(), 160_000);
    drop(reopened);

    let mut reopened2 =
        PowWallet::open_encrypted(&path, password, chain, primary.clone()).unwrap();
    assert_eq!(reopened2.subaddress_keys_len(), 4);
    assert_eq!(reopened2.subaddress_key(3).unwrap().pk, pk3);

    // Spend AFTER reopen: cross-subaddress consolidation using idx0 + idx3
    // (relation-checking mock prover). This proves the reopened wallet still
    // controls the extra subaddress secret, not merely its public metadata.
    let mock = MockProver::new();
    let pending = reopened2
        .build_consolidation_tx(&mock, FeeTier::Standard)
        .unwrap()
        .unwrap();
    assert_eq!(mock.calls(), 1);
    let mut input_values: Vec<u64> = pending.inputs.iter().map(|input| input.value).collect();
    input_values.sort_unstable();
    assert_eq!(input_values, vec![60_000, 100_000]);
    let txid = pending.tx.txid().unwrap();
    let tx = pending.tx.clone();
    let block108 = sc.append(
        CoinbaseV1 {
            version: 1,
            height: 108,
            subsidy: subsidy_atoms(108),
            fees_total: 10_000,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: foreign.pk,
                rho: words(0x7800, 0),
                rcm: words(0x7800, 1),
            }],
        },
        vec![tx],
    );
    reopened2.scan_block(&block108, &RealSpendProverV1).unwrap();
    assert!(matches!(
        reopened2.pending(&txid).unwrap().status,
        gram_wallet::pow::PendingStatus::Confirmed { height: 108, .. }
    ));
    assert_eq!(reopened2.notes().filter(|note| note.value == 75_000).count(), 2);
    drop(reopened2);

    let reopened3 = PowWallet::open_encrypted(&path, password, chain, primary).unwrap();
    assert_eq!(reopened3.subaddress_keys_len(), 4);
    assert_eq!(reopened3.subaddress_key(3).unwrap().pk, pk3);
    assert_eq!(reopened3.notes().filter(|note| note.value == 75_000).count(), 2);
}
