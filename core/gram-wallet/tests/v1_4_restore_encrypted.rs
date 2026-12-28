//! V1-4 restore, encrypted PowWallet persistence, payment export and
//! consolidation tests (mock relation prover; real proof path covered by
//! `v1_4_cold_e2e` and existing real wallet tests).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use gram_circuit_v1::native::relation_v1;
use gram_circuit_v1::types::StatementV1;
use gram_pow::{
    note_commitment_v1, subsidy_atoms, CoinbaseOutputV1, CoinbaseV1, ExitOpeningV1, Header,
    validate_turnstile_exit_v1, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{BlockBody, BlockTransaction, TxKind};
use gram_types::{hash_tagged, Hash};
use gram_wallet::coinselect::{select_coins_v1, CoinSelectionV1, FeeTier};
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, UnsignedSpendBundleV1,
    WatchOnlyWallet,
};
use gram_wallet::mnemonic::{mnemonic_from_entropy_24_v1, mnemonic_from_entropy_25_v1};
use gram_wallet::memo::{make_outgoing_record_v1, MemoV1, OutgoingRecordV1};
use gram_wallet::payment::verify_payment_proof_v1;
use gram_wallet::pow::{
    statement_and_witness_v1, NoteStatus, PowWallet, PowWalletError, RealSpendProverV1,
    TxProveRequestV1, TxProver,
};
use gram_wallet::{
    digest_to_field_v1, encrypt_note_v1, encrypt_note_v1_with_memo_with_seed_and_secret,
    encrypt_outgoing_record_output_v1, WalletError, WalletKeys,
};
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
    let crho1 = words(0x6100, 2);
    let crcm1 = words(0x6100, 3);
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
            ek_kem: recipient.bundle().ek_kem,
            value: 110_000,
            rho: rrho1,
            rcm: rrcm1,
            memo: "first memo".to_string(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 40_000,
            rho: crho1,
            rcm: crcm1,
        },
        exit_openings: None,
    };
    // HIGH-2: subaddress bounds (64/u32::MAX) and rejected FIPS203 key material.
    let mut bad_change_subaddr = bundle107.clone();
    bad_change_subaddr.change.subaddr = 64;
    assert!(matches!(
        signer.inspect(&bad_change_subaddr),
        Err(WalletError::ColdSignRejected(_))
    ));
    assert_eq!(
        UnsignedSpendBundleV1::decode(&bad_change_subaddr.encode().unwrap()),
        Err(WalletError::InvalidColdBundle)
    );
    for bad_subaddr in [64u32, u32::MAX] {
        let mut bad_input = bundle107.clone();
        bad_input.inputs[0].subaddr = bad_subaddr;
        assert!(matches!(
            signer.inspect(&bad_input),
            Err(WalletError::ColdSignRejected(_))
        ));
        assert_eq!(
            UnsignedSpendBundleV1::decode(&bad_input.encode().unwrap()),
            Err(WalletError::InvalidColdBundle)
        );
    }
    let mut bad_ek = bundle107.clone();
    bad_ek.recipient.ek_kem[0] = 0x01;
    bad_ek.recipient.ek_kem[1] = 0x0D;
    assert!(matches!(
        signer.inspect(&bad_ek),
        Err(WalletError::ColdSignRejected(_))
    ));
    assert_eq!(
        UnsignedSpendBundleV1::decode(&bad_ek.encode().unwrap()),
        Err(WalletError::InvalidColdBundle)
    );
    let mock = MockProver::new();
    // Cold TurnstileExit builds its canonical ciphertext from validated
    // openings (ct0 exit layout, ct1 all zero).
    let exit_openings = [
        ExitOpeningV1 {
            value: 110_000,
            pk: recipient.pk,
            rho: rrho1,
            rcm: rrcm1,
        },
        ExitOpeningV1 {
            value: 40_000,
            pk: pk0,
            rho: crho1,
            rcm: crcm1,
        },
    ];
    let mut exit_bundle = bundle107.clone();
    exit_bundle.exit_openings = Some(exit_openings.clone());
    let exit_mock = MockProver::new();
    let signed_exit = signer.sign_with_prover(&exit_bundle, &exit_mock).unwrap();
    assert_eq!(signed_exit.transaction.kind().unwrap(), TxKind::TurnstileExit);
    assert!(signed_exit.transaction.ct1.iter().all(|byte| *byte == 0));
    assert_eq!(
        validate_turnstile_exit_v1(
            &g,
            &[
                note_commitment_v1(&g, 110_000, &recipient.pk, &rrho1, &rrcm1).unwrap(),
                note_commitment_v1(&g, 40_000, &pk0, &crho1, &crcm1).unwrap(),
            ],
            &exit_openings,
            &signed_exit.transaction.ct0,
            &signed_exit.transaction.ct1,
        )
        .unwrap(),
        150_000
    );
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
        &tx107,
        &g,
        &recipient.pk,
        110_000,
    )
    .unwrap();
    assert_eq!(v107.value, 110_000);
    assert_eq!(v107.memo, b"first memo");

    // Second payment: one real input + auto fresh zero dummy; change == 0.
    let rrho2 = words(0x6300, 0);
    let rrcm2 = words(0x6300, 1);
    let crho2 = words(0x6300, 2);
    let crcm2 = words(0x6300, 3);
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
            ek_kem: recipient.bundle().ek_kem,
            value: 30_000,
            rho: rrho2,
            rcm: rrcm2,
            memo: "second memo".to_string(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 0,
            rho: crho2,
            rcm: crcm2,
        },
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
        vec![tx113.clone()],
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
        &proof108, &tx107, &g, &recipient.pk, 110_000,
    )
    .unwrap();
    assert_eq!(verified108.value, 110_000);
    assert_eq!(verified108.memo, b"first memo");
    let proof113 = final_wallet.export_payment_proof(&txid113).unwrap();
    let verified113 = verify_payment_proof_v1(
        &proof113, &tx113, &g, &recipient.pk, 30_000,
    )
    .unwrap();
    assert_eq!(verified113.value, 30_000);
    assert_eq!(verified113.memo, b"second memo");
    let mut tampered = proof113.clone();
    tampered.value = 30_001;
    assert!(verify_payment_proof_v1(
        &tampered, &tx113, &g, &recipient.pk, 30_000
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
    assert_eq!(reopened2.notes().filter(|note| note.value == 150_000).count(), 1);
    drop(reopened2);

    let reopened3 = PowWallet::open_encrypted(&path, password, chain, primary).unwrap();
    assert_eq!(reopened3.subaddress_keys_len(), 4);
    assert_eq!(reopened3.subaddress_key(3).unwrap().pk, pk3);
    assert_eq!(reopened3.notes().filter(|note| note.value == 150_000).count(), 1);
}

#[test]
fn consolidation_deterministic_four_notes_and_one_atom_merge() {
    let chain = chain_id();
    let entropy = [0x5Fu8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF6; 32], 0).unwrap();
    let max_two_spendable = |wallet: &PowWallet| -> u64 {
        let mut values: Vec<u64> = wallet
            .notes()
            .filter(|note| {
                matches!(
                    wallet.note_status(&note.commitment),
                    Some(NoteStatus::Spendable)
                )
            })
            .map(|note| note.value)
            .collect();
        values.sort_unstable_by(|a, b| b.cmp(a));
        values.into_iter().take(2).sum()
    };

    // [40000 x 4] -> [40000, 40000, 70000] -> [70000, 70000].
    let mut sc = SChain::new(chain);
    let mut outputs = Vec::new();
    for index in 0..4u8 {
        outputs.push(CoinbaseOutputV1 {
            value: 40_000,
            pk: pk0,
            rho: words(0x8100, index),
            rcm: words(0x8100, index + 8),
        });
    }
    sc.append_simple(outputs);
    for height in 2..=106u64 {
        sc.append(coinbase_foreign(&foreign, height, 0x8200 + height), Vec::new());
    }
    let mut wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 1, None, 6,
    )
    .unwrap();
    let prover = MockProver::new();
    assert_eq!(max_two_spendable(&wallet), 80_000);

    let first = wallet
        .build_consolidation_tx(&prover, FeeTier::Standard)
        .unwrap()
        .unwrap();
    assert_eq!(first.output_openings[0].value, 70_000);
    assert_eq!(first.output_openings[1].value, 0);
    let tx1 = first.tx.clone();
    let body107 = sc.append(
        CoinbaseV1 {
            version: 1,
            height: 107,
            subsidy: subsidy_atoms(107),
            fees_total: 10_000,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: foreign.pk,
                rho: words(0x8300, 0),
                rcm: words(0x8300, 1),
            }],
        },
        vec![tx1],
    );
    wallet.scan_block(&body107, &RealSpendProverV1).unwrap();
    for height in 108..=112u64 {
        let body = sc.append(coinbase_foreign(&foreign, height, 0x8300 + height), Vec::new());
        wallet.scan_block(&body, &RealSpendProverV1).unwrap();
    }
    assert_eq!(max_two_spendable(&wallet), 110_000);
    assert_eq!(wallet.notes().filter(|note| note.value == 70_000).count(), 1);

    let second = wallet
        .build_consolidation_tx(&prover, FeeTier::Standard)
        .unwrap()
        .unwrap();
    assert_eq!(second.output_openings[0].value, 70_000);
    assert_eq!(second.output_openings[1].value, 0);
    let tx2 = second.tx.clone();
    let body113 = sc.append(
        CoinbaseV1 {
            version: 1,
            height: 113,
            subsidy: subsidy_atoms(113),
            fees_total: 10_000,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: foreign.pk,
                rho: words(0x8400, 0),
                rcm: words(0x8400, 1),
            }],
        },
        vec![tx2],
    );
    wallet.scan_block(&body113, &RealSpendProverV1).unwrap();
    for height in 114..=118u64 {
        let body = sc.append(coinbase_foreign(&foreign, height, 0x8400 + height), Vec::new());
        wallet.scan_block(&body, &RealSpendProverV1).unwrap();
    }
    assert_eq!(max_two_spendable(&wallet), 140_000);
    let final_vals: Vec<u64> = wallet
        .notes()
        .filter(|note| {
            matches!(
                wallet.note_status(&note.commitment),
                Some(NoteStatus::Spendable)
            )
        })
        .map(|note| note.value)
        .collect();
    assert_eq!(final_vals, vec![70_000, 70_000]);
    assert!(wallet.notes().all(|note| note.value > 0));

    // [5000, 5001, 50000] fee 10000 -> merge to 1 atom, never None.
    let mut tiny = SChain::new(chain);
    tiny.append_simple(vec![
        CoinbaseOutputV1 {
            value: 5_000,
            pk: pk0,
            rho: words(0x8500, 0),
            rcm: words(0x8500, 1),
        },
        CoinbaseOutputV1 {
            value: 5_001,
            pk: pk0,
            rho: words(0x8500, 2),
            rcm: words(0x8500, 3),
        },
        CoinbaseOutputV1 {
            value: 50_000,
            pk: pk0,
            rho: words(0x8500, 4),
            rcm: words(0x8500, 5),
        },
    ]);
    for height in 2..=106u64 {
        tiny.append(coinbase_foreign(&foreign, height, 0x8600 + height), Vec::new());
    }
    let mut tiny_wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &tiny.blocks, &phrase, "", 0, 1, None, 6,
    )
    .unwrap();
    let one = tiny_wallet
        .build_consolidation_tx(&prover, FeeTier::Standard)
        .unwrap()
        .expect("1-atom merge must not return None");
    assert_eq!(one.output_openings[0].value, 1);
    assert_eq!(one.output_openings[1].value, 0);
    assert_eq!(one.inputs[0].value + one.inputs[1].value, 10_001);
}

fn mallory_statement(
    g: &[u32; 12],
    anchor: &[u32; 12],
    nf0: &[u32; 12],
    nf1: &[u32; 12],
    cm0: &[u32; 12],
    cm1: &[u32; 12],
) -> StatementV1 {
    StatementV1 {
        g_pool1: digest_to_field_v1(g).unwrap(),
        anchor_root: digest_to_field_v1(anchor).unwrap(),
        nf: [
            digest_to_field_v1(nf0).unwrap(),
            digest_to_field_v1(nf1).unwrap(),
        ],
        cm_out: [
            digest_to_field_v1(cm0).unwrap(),
            digest_to_field_v1(cm1).unwrap(),
        ],
        fee: 10_000,
        ct_binding_digest: digest_to_field_v1(cm0).unwrap(),
    }
}

fn mallory_funding(
    chain: Hash,
    pk: &[u32; 12],
    foreign: &WalletKeys,
) -> (SChain, [u32; 4], [u32; 4]) {
    let mut sc = SChain::new(chain);
    let rho = words(0x9100, 0);
    let rcm = words(0x9100, 1);
    sc.append_simple(vec![CoinbaseOutputV1 {
        value: 100_000,
        pk: *pk,
        rho,
        rcm,
    }]);
    for height in 2..=106u64 {
        sc.append(coinbase_foreign(foreign, height, 0x9200 + height), Vec::new());
    }
    (sc, rho, rcm)
}

#[test]
fn mallory_public_address_cannot_authenticate_memo02_but_positive_note_credits() {
    let chain = chain_id();
    let entropy = [0x71u8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let g = signer.g_pool1();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let victim_bundle = signer.address_bundle_v1(0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF7; 32], 0).unwrap();
    let (mut sc, _rho0, _rcm0) = mallory_funding(chain, &pk0, &foreign);
    let mut wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 1, None, 6,
    )
    .unwrap();
    let mut watch = WatchOnlyWallet::from_full_view_key(signer.full_view_key_v1(1).unwrap());
    let mut telemetry = gram_wallet::ScanTelemetry::default();
    for body in &sc.blocks {
        watch.scan_block(body, &mut telemetry).unwrap();
    }
    assert_eq!(wallet.notes().count(), 1);
    assert_eq!(watch.notes.len(), 1);
    assert_eq!(wallet.payments().count(), 0);
    assert_eq!(watch.payments.len(), 0);

    // Mallory has only the public address (pk, ek): no private ovk, so no
    // valid memo02 MAC. Try both a positive-value and value-zero forged
    // self-change output, each with a sibling Normal output.
    let bad_record = OutgoingRecordV1 {
        pk: foreign.pk,
        value: 100,
        rho: words(0x9300, 0),
        rcm: words(0x9300, 1),
        sent_shared_secret: [0x44; 32],
        ovk_mac: [0u8; 16],
        memo: b"scam".to_vec(),
    };
    let mut anchor = wallet.commitment_root();
    for (attempt, value) in [77u64, 0u64].into_iter().enumerate() {
        let self_rho = words(0x9400 + attempt as u64 * 2, 0);
        let self_rcm = words(0x9400 + attempt as u64 * 2, 1);
        let forged = encrypt_outgoing_record_output_v1(
            &g,
            &victim_bundle,
            value,
            &self_rho,
            &self_rcm,
            &bad_record,
        )
        .unwrap();
        let sibling = encrypt_note_v1(
            &g,
            &foreign.bundle(),
            5,
            &words(0x9500 + attempt as u64, 0),
            &words(0x9500 + attempt as u64, 1),
        )
        .unwrap();
        let nf0 = note_commitment_v1(
            &g,
            900 + attempt as u64,
            &foreign.pk,
            &words(0x9600, 0),
            &words(0x9600, 1),
        )
        .unwrap();
        let nf1 = note_commitment_v1(
            &g,
            800 + attempt as u64,
            &foreign.pk,
            &words(0x9600, 2),
            &words(0x9600, 3),
        )
        .unwrap();
        let statement = mallory_statement(
            &g,
            &anchor,
            &nf0,
            &nf1,
            &forged.commitment,
            &sibling.commitment,
        );
        let tx = BlockTransaction {
            statement,
            ct0: forged.ciphertext,
            ct1: sibling.ciphertext,
            proof: Vec::new(),
            exit_openings: None,
        };
        let height = 107 + attempt as u64;
        let body = sc.append(
            coinbase_foreign(&foreign, height, 0x9700 + height),
            vec![tx],
        );
        wallet.scan_block(&body, &RealSpendProverV1).unwrap();
        watch.scan_block(&body, &mut telemetry).unwrap();
        anchor = wallet.commitment_root();
        assert_eq!(wallet.payments().count(), 0);
        assert_eq!(watch.payments.len(), 0);
        if value > 0 {
            // R2-HIGH-1: the value is real incoming money committed to pk;
            // only the unauthenticated outgoing history is rejected.
            assert!(wallet.note_status(&forged.commitment).is_some());
            assert!(watch.notes.iter().any(|note| note.commitment == forged.commitment));
        } else {
            assert!(wallet.note_status(&forged.commitment).is_none());
            assert!(watch.notes.iter().all(|note| note.commitment != forged.commitment));
        }
    }
    assert_eq!(wallet.notes().count(), 2);
    assert_eq!(watch.notes.len(), 2);
    assert_eq!(wallet.total_balance(), 100_077);
    assert!(wallet.notes().any(|note| note.value == 77));
    assert!(watch.notes.iter().any(|note| note.value == 77));
}

#[test]
fn pow_wallet_defense_in_depth_rejects_valid_memo02_without_owned_nullifier() {
    let chain = chain_id();
    let entropy = [0x72u8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", chain, 0).unwrap();
    let g = signer.g_pool1();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let victim_bundle = signer.address_bundle_v1(0).unwrap();
    let ovk = signer.full_view_key_v1(1).unwrap().ovk;
    let foreign = WalletKeys::from_seed(chain, &[0xF8; 32], 0).unwrap();
    let (mut sc, _, _) = mallory_funding(chain, &pk0, &foreign);
    let mut wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase, "", 0, 1, None, 6,
    )
    .unwrap();
    let anchor = wallet.commitment_root();
    let self_rho = words(0x9800, 0);
    let self_rcm = words(0x9800, 1);
    let sibling_rho = words(0x9800, 2);
    let sibling_rcm = words(0x9800, 3);
    let (sibling, ss) = encrypt_note_v1_with_memo_with_seed_and_secret(
        &g,
        &foreign.bundle(),
        100,
        &sibling_rho,
        &sibling_rcm,
        &MemoV1::Utf8("scam".to_string()),
        &[0x91; 32],
    )
    .unwrap();
    let record = make_outgoing_record_v1(
        &g,
        &ovk,
        &self_rho,
        &self_rcm,
        &foreign.pk,
        100,
        &sibling_rho,
        &sibling_rcm,
        &ss,
        b"scam",
    )
    .unwrap();
    let forged = encrypt_outgoing_record_output_v1(
        &g,
        &victim_bundle,
        77,
        &self_rho,
        &self_rcm,
        &record,
    )
    .unwrap();
    let nf0 = note_commitment_v1(&g, 901, &foreign.pk, &words(0x9900, 0), &words(0x9900, 1)).unwrap();
    let nf1 = note_commitment_v1(&g, 801, &foreign.pk, &words(0x9900, 2), &words(0x9900, 3)).unwrap();
    let tx = BlockTransaction {
        statement: mallory_statement(
            &g,
            &anchor,
            &nf0,
            &nf1,
            &forged.commitment,
            &sibling.commitment,
        ),
        ct0: forged.ciphertext,
        ct1: sibling.ciphertext,
        proof: Vec::new(),
        exit_openings: None,
    };
    let body = sc.append(coinbase_foreign(&foreign, 107, 0x9901), vec![tx]);
    wallet.scan_block(&body, &RealSpendProverV1).unwrap();
    // MAC and sibling binding both pass (ovk known in this adversarial test),
    // but the transaction spends no wallet-owned/known nullifier: no outgoing
    // payment history, while the positive 77 note is still legitimate credit.
    assert_eq!(wallet.payments().count(), 0);
    assert!(wallet.note_status(&forged.commitment).is_some());
    assert_eq!(wallet.notes().count(), 2);
    assert_eq!(wallet.total_balance(), 100_077);
}

#[test]
fn r2_cross_subaddress_cold_spend_gap1_pow_wallet_credits_positive_change() {
    let chain = chain_id();
    let entropy = [0x73u8; 32];
    let phrase25 = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase25, "", chain, 0).unwrap();
    let g = signer.g_pool1();
    let pk5 = signer.derive_pk_v1(5).unwrap();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xF9; 32], 0).unwrap();
    let mut sc = SChain::new(chain);
    let rho = words(0xA100, 0);
    let rcm = words(0xA100, 1);
    sc.append_simple(vec![CoinbaseOutputV1 {
        value: 100_000,
        pk: pk5,
        rho,
        rcm,
    }]);
    for height in 2..=106u64 {
        sc.append(coinbase_foreign(&foreign, height, 0xA200 + height), Vec::new());
    }
    // Obtain the canonical path/root from a full-view restore.
    let full_view_wallet = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase25, "", 0, 6, None, 6,
    )
    .unwrap();
    let anchor = full_view_wallet.commitment_root();
    let path = full_view_wallet.commitment_path(0).unwrap();
    let rrho = words(0xA300, 0);
    let rrcm = words(0xA300, 1);
    let crho = words(0xA300, 2);
    let crcm = words(0xA300, 3);
    let bundle = UnsignedSpendBundleV1 {
        g_pool1: g,
        anchor_root: anchor,
        height: 106,
        fee: 10_000,
        inputs: vec![BundleInputV1 {
            is_dummy: false,
            subaddr: 5,
            value: 100_000,
            rho,
            rcm,
            pos_bits: pos_bits(0),
            siblings: path,
        }],
        recipient: BundleRecipientV1 {
            pk: foreign.pk,
            ek_kem: foreign.bundle().ek_kem,
            value: 30_000,
            rho: rrho,
            rcm: rrcm,
            memo: "gap1 change credit".to_string(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 60_000,
            rho: crho,
            rcm: crcm,
        },
        exit_openings: None,
    };
    let prover = MockProver::new();
    let signed = signer.sign_with_prover(&bundle, &prover).unwrap();
    let body = sc.append(
        coinbase_foreign(&foreign, 107, 0xA401),
        vec![signed.transaction],
    );
    assert_eq!(pk0, signer.derive_pk_v1(0).unwrap());

    // Gap=1 wallet owns only subaddr0: it cannot know the subaddr5 input
    // nullifier, so outgoing auth must fail, but the 60,000 change note is
    // real incoming credit committed to its own pk.
    let gap1 = PowWallet::restore_from_mnemonic_blocks(
        chain, &sc.blocks, &phrase25, "", 0, 1, None, 6,
    )
    .unwrap();
    assert_eq!(gap1.payments().count(), 0);
    assert_eq!(gap1.notes().count(), 1);
    assert_eq!(gap1.total_balance(), 60_000);
    assert_eq!(
        gap1.notes().next().unwrap().commitment,
        note_commitment_v1(&g, 60_000, &pk0, &crho, &crcm).unwrap()
    );

    let mut watch = WatchOnlyWallet::from_full_view_key(signer.full_view_key_v1(1).unwrap());
    let mut telemetry = gram_wallet::ScanTelemetry::default();
    for block in &sc.blocks {
        watch.scan_block(block, &mut telemetry).unwrap();
    }
    let watch_total: u64 = watch.notes.iter().map(|note| note.value).sum();
    assert_eq!(u128::from(watch_total), gap1.total_balance());
    assert_eq!(watch_total, 60_000);
    let _ = body;
}

#[test]
fn r2_birthday_restore_credits_change_at_birthday_after_pre_birthday_input() {
    let chain = chain_id();
    let entropy = [0x74u8; 32];
    let phrase25 = mnemonic_from_entropy_25_v1(&entropy, 0).unwrap();
    let phrase24 = mnemonic_from_entropy_24_v1(&entropy);
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase25, "", chain, 0).unwrap();
    let g = signer.g_pool1();
    let pk0 = signer.derive_pk_v1(0).unwrap();
    let foreign = WalletKeys::from_seed(chain, &[0xFA; 32], 0).unwrap();
    let birthday = 107u64;
    let mut sc = SChain::new(chain);
    let rho = words(0xB100, 0);
    let rcm = words(0xB100, 1);
    sc.append_simple(vec![CoinbaseOutputV1 {
        value: 100_000,
        pk: pk0,
        rho,
        rcm,
    }]);
    for height in 2..=106u64 {
        sc.append(coinbase_foreign(&foreign, height, 0xB200 + height), Vec::new());
    }
    let pre = PowWallet::restore_from_mnemonic_blocks(
        chain,
        &sc.blocks,
        &phrase24,
        "",
        0,
        1,
        Some(birthday),
        6,
    )
    .unwrap();
    assert_eq!(pre.total_balance(), 0);
    let anchor = pre.commitment_root();
    let path = pre.commitment_path(0).unwrap();
    let rrho = words(0xB300, 0);
    let rrcm = words(0xB300, 1);
    let crho = words(0xB300, 2);
    let crcm = words(0xB300, 3);
    let bundle = UnsignedSpendBundleV1 {
        g_pool1: g,
        anchor_root: anchor,
        height: 106,
        fee: 10_000,
        inputs: vec![BundleInputV1 {
            is_dummy: false,
            subaddr: 0,
            value: 100_000,
            rho,
            rcm,
            pos_bits: pos_bits(0),
            siblings: path,
        }],
        recipient: BundleRecipientV1 {
            pk: foreign.pk,
            ek_kem: foreign.bundle().ek_kem,
            value: 50_000,
            rho: rrho,
            rcm: rrcm,
            memo: "birthday change".to_string(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 40_000,
            rho: crho,
            rcm: crcm,
        },
        exit_openings: None,
    };
    let prover = MockProver::new();
    let signed = signer.sign_with_prover(&bundle, &prover).unwrap();
    sc.append(
        coinbase_foreign(&foreign, birthday, 0xB401),
        vec![signed.transaction],
    );

    // The 100k funding note is below birthday (and not credited); the spend
    // occurs exactly at birthday and routes 40k positive change to subaddr0.
    let restored = PowWallet::restore_from_mnemonic_blocks(
        chain,
        &sc.blocks,
        &phrase24,
        "",
        0,
        1,
        Some(birthday),
        6,
    )
    .unwrap();
    assert_eq!(restored.payments().count(), 0);
    assert_eq!(restored.notes().count(), 1);
    assert_eq!(restored.total_balance(), 40_000);
    assert_eq!(
        restored.notes().next().unwrap().created_height,
        birthday
    );
}
