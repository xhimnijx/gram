//! Phase V1-2 `gram-storage` core integration tests (no STARK proofs).
//!
//! Long coinbase-only chains use `ValidationMode::SkipPow` (enabled only by
//! the opt-in `test-utils` feature) so they do not mine Argon2d at MAX_TARGET.
//! All other consensus/state rules run unchanged.  Real Plonky3 proof E2E is
//! in `v1_2_real_proof.rs`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gram_pow::{
    subsidy_atoms, CoinbaseOutputV1, CoinbaseV1, DigestV1, Header, GENESIS_TIME, KOALA_BEAR_MODULUS,
    MAX_TARGET,
};
use gram_storage::{
    empty_state_root, BlockBody, BlockTemplate, ReorgFailpoint, StateInfo, Storage, StorageError,
    UndoBlock, ValidationMode,
};
use gram_types::{hash_tagged, Hash};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-storage-v12-tests");
        fs::create_dir_all(&dir).unwrap();
        let number = NEXT_DB.fetch_add(1, Ordering::SeqCst);
        let path = dir.join(format!("{tag}-{}-{number}.redb", std::process::id()));
        let _ = fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn g_main() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn open_relaxed(db: &TempDb) -> Storage {
    let g = g_main();
    Storage::open_with_mode(
        &db.path,
        g,
        Some(empty_state_root(&g)),
        ValidationMode::SkipPow,
    )
    .unwrap()
}

fn try_open_relaxed(db: &TempDb) -> Result<Storage, StorageError> {
    let g = g_main();
    Storage::open_with_mode(
        &db.path,
        g,
        Some(empty_state_root(&g)),
        ValidationMode::SkipPow,
    )
}

fn init_relaxed(db: &TempDb) -> Storage {
    let g = g_main();
    let mut st = open_relaxed(db);
    let header = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&g),
        gram_pow::tx_merkle_root(&[]),
    );
    st.initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .unwrap();
    st
}

fn digest_seed(tag: &str, seed: u64, index: u8) -> DigestV1 {
    let hash = hash_tagged(tag, &[&seed.to_le_bytes(), &[index]]);
    let mut out = [0u32; 12];
    for (i, word) in out.iter_mut().enumerate() {
        let raw = u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap());
        *word = raw % KOALA_BEAR_MODULUS;
    }
    out
}

fn words_seed(tag: &str, seed: u64, index: u8) -> [u32; 4] {
    let digest = digest_seed(tag, seed, index);
    [digest[0], digest[1], digest[2], digest[3]]
}

fn output_value_commitment(gp1: &DigestV1, output: &CoinbaseOutputV1) -> DigestV1 {
    gram_pow::note_commitment_v1(gp1, output.value, &output.pk, &output.rho, &output.rcm).unwrap()
}

fn coinbase_custom(
    _gp1: &DigestV1,
    height: u64,
    fees: u64,
    outputs: Vec<(u64, DigestV1, [u32; 4], [u32; 4])>,
) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    CoinbaseV1 {
        version: 1,
        height,
        subsidy,
        fees_total: fees,
        outputs: outputs
            .into_iter()
            .map(|(value, pk, rho, rcm)| CoinbaseOutputV1 {
                value,
                pk,
                rho,
                rcm,
            })
            .collect(),
    }
}

/// `count` positive outputs, actual minted sum `actual` (defaults to the full
/// subsidy+fees entitlement).  Under-minting is a pool_v1 feature.
fn coinbase_v1(
    gp1: &DigestV1,
    height: u64,
    fees: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    let cap = subsidy.checked_add(fees).unwrap();
    let total = actual.unwrap_or(cap);
    assert!((1..=128).contains(&count));
    assert!(total >= count as u64 && total <= cap);
    let mut values = vec![1u64; count];
    values[count - 1] = total - (count as u64 - 1);
    let outputs = values
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            (
                value,
                digest_seed("gram/v12/test/cb-pk", seed, i as u8),
                words_seed("gram/v12/test/cb-rho", seed, i as u8),
                words_seed("gram/v12/test/cb-rcm", seed, i as u8),
            )
        })
        .collect();
    coinbase_custom(gp1, height, fees, outputs)
}

fn seal_plain(
    st: &Storage,
    timestamp: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> BlockBody {
    let height = st.tip().unwrap().height + 1;
    let coinbase = coinbase_v1(&st.g_pool1(), height, 0, seed, count, actual);
    st.seal_next_block(BlockTemplate {
        timestamp,
        nonce: 0,
        coinbase,
        transactions: vec![],
    })
    .unwrap()
}

fn connect(st: &mut Storage, body: &BlockBody) {
    st.connect_block(body).unwrap();
}

// ---------------------------------------------------------------------------
// Genesis, schema v2, pinned open
// ---------------------------------------------------------------------------

#[test]
fn genesis_validation_schema_v2_reopen_and_pinned_identity() {
    let g = g_main();
    let root = empty_state_root(&g);
    let header = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        root,
        gram_pow::tx_merkle_root(&[]),
    );

    // Strict production open: wrong nonce/time rejected before Argon2d PoW.
    let strict = TempDb::new("genesis-strict");
    let mut st = Storage::open(&strict.path, g, Some(root)).unwrap();
    assert!(matches!(
        st.initialize_genesis(&header, 1),
        Err(StorageError::InvalidGenesis(_))
    ));
    assert!(matches!(
        st.initialize_genesis_with_time(&header, 0, GENESIS_TIME + 1),
        Err(StorageError::InvalidGenesis(_))
    ));
    drop(st);

    // Relaxed init for the long tests (test-utils only).
    let db = TempDb::new("genesis-good");
    let mut st = open_relaxed(&db);
    assert!(matches!(st.state(), Err(StorageError::NotInitialized)));
    let bid = st
        .initialize_genesis_with_time_and_id(&header, 0, GENESIS_TIME, header.block_id())
        .unwrap();
    assert_eq!(bid, header.block_id());
    assert!(matches!(
        st.initialize_genesis_with_time(&header, 0, GENESIS_TIME),
        Err(StorageError::AlreadyInitialized)
    ));
    let tip = st.tip().unwrap();
    assert_eq!(tip.height, 0);
    assert_eq!(tip.state_root, root);
    let state = st.state().unwrap();
    assert_eq!(state.state_root, root);
    assert_eq!(state.pool_version, 1);
    assert_eq!(state.commitment_leaf_count, 0);
    assert_eq!(state.nullifier_count, 0);
    assert_eq!(state.total_supply, 0);
    assert_eq!(state.commitment_root, gram_storage::commitment_empty_roots(&st.g_pool1())[32]);
    assert_eq!(state.nullifier_root, gram_storage::nf_empty_root());
    assert_eq!(st.commitment_path(0).unwrap(), None);
    assert_eq!(st.genesis_header().unwrap(), header);

    // The actual redb table names/version are schema v2.
    {
        let rt = st; // drop before raw redb access below
        drop(rt);
    }
    let raw = Database::create(&db.path).unwrap();
    let rt = raw.begin_read().unwrap();
    let meta = rt
        .open_table(TableDefinition::<&[u8], &[u8]>::new("gram/v2/meta"))
        .unwrap();
    let schema = meta.get(b"schema.version".as_slice()).unwrap().unwrap();
    assert_eq!(schema.value(), &2u32.to_le_bytes()[..]);
    drop(schema);
    let old_v1 = rt.open_table(TableDefinition::<&[u8], &[u8]>::new("gram/v1/meta"));
    assert!(old_v1.is_err(), "v2 storage must not reuse v1 tables");
    drop(meta);
    drop(rt);
    drop(raw);

    // Reopen, same identity; wrong chain / expected root rejected.
    let st = open_relaxed(&db);
    assert_eq!(st.tip().unwrap().state_root, root);
    drop(st);
    let other = [7u8; 64];
    assert!(matches!(
        Storage::open_with_mode(
            &db.path,
            other,
            Some(empty_state_root(&other)),
            ValidationMode::SkipPow
        ),
        Err(StorageError::SchemaMismatch(_))
    ));
    assert!(matches!(
        Storage::open_with_mode(&db.path, g, Some([9u8; 64]), ValidationMode::SkipPow),
        Err(StorageError::InvalidInput(_))
    ));

    // open_pinned pins the stored canonical genesis block id.
    let pinned = Storage::open_pinned(&db.path, g, Some(root), bid).unwrap();
    assert_eq!(pinned.tip().unwrap().block_id, bid);
    drop(pinned);
    assert!(matches!(
        Storage::open_pinned(&db.path, g, Some(root), [0u8; 64]),
        Err(StorageError::InvalidGenesis(_))
    ));
}

// ---------------------------------------------------------------------------
// Dynamic 1..=128 coinbase outputs, under-mint accounting, maturity
// ---------------------------------------------------------------------------

#[test]
fn dynamic_coinbase_counts_under_mint_maturity_activation_and_rollback() {
    let db = TempDb::new("dynamic-maturity");
    let mut st = init_relaxed(&db);
    let gp1 = st.g_pool1();
    let cycle = [128usize, 3, 1, 64, 2, 7, 16, 32];
    let mut ts = GENESIS_TIME;
    let mut h1_commitments = Vec::new();
    let mut h2_commitments = Vec::new();
    let mut expected_coinbase_value = 0u128;
    for height in 1..=100u64 {
        let count = cycle[((height - 1) as usize) % cycle.len()];
        ts += 120;
        let body = seal_plain(&st, ts, 500 + height, count, Some(count as u64));
        let cb = body.coinbase.as_ref().unwrap();
        let commitments: Vec<DigestV1> = cb
            .outputs
            .iter()
            .map(|output| output_value_commitment(&gp1, output))
            .collect();
        assert_eq!(commitments.len(), count);
        if height == 1 {
            h1_commitments = commitments.clone();
        }
        if height == 2 {
            h2_commitments = commitments.clone();
        }
        connect(&mut st, &body);
        expected_coinbase_value += count as u128;
        let state = st.state().unwrap();
        assert_eq!(state.height, height);
        assert_eq!(state.commitment_leaf_count, 0);
        assert_eq!(state.commitment_root, gram_storage::commitment_empty_roots(&gp1)[32]);
        assert_eq!(state.supply.subsidy_issued, height as u128 * 5_000_000_000);
        assert_eq!(state.supply.coinbase_value, expected_coinbase_value);
        // Under-mint: every atom of entitlement not minted is tracked as
        // burned/unclaimed, keeping total_supply == subsidy_issued.
        assert_eq!(state.supply.burned, state.supply.subsidy_issued - expected_coinbase_value);
        assert_eq!(state.active_and_immature_pool_value, expected_coinbase_value);
        assert_eq!(state.total_supply, state.supply.subsidy_issued);
        assert_eq!(state.supply.check_invariant().unwrap(), expected_coinbase_value);
    }
    let state100 = st.state().unwrap();
    assert_eq!(st.tip().unwrap().height, 100);
    assert_eq!(st.counts().unwrap().immature_buckets, 100);
    assert_eq!(h1_commitments.len(), 128);

    // h=101 activates bucket 1 (the 128 outputs of height 1) in order before
    // the new coinbase is stored.  No regular proof transactions are involved.
    ts += 120;
    let body101 = seal_plain(&st, ts, 999, 5, Some(5));
    connect(&mut st, &body101);
    let state101 = st.state().unwrap();
    assert_eq!(state101.commitment_leaf_count, 128);
    for (index, commitment) in h1_commitments.iter().enumerate() {
        assert_eq!(st.commitment_leaf(index as u64).unwrap(), Some(*commitment));
    }
    let raw = st.raw_undo_bytes(&st.tip().unwrap().block_id).unwrap().unwrap();
    let undo101 = UndoBlock::decode_checked(&raw).unwrap();
    assert_eq!(undo101.activated_leaves, h1_commitments);
    assert_eq!(undo101.prior_commitment_leaf_count, 0);
    assert_eq!(undo101.prior_commitment_root, state100.commitment_root);
    assert_eq!(st.counts().unwrap().immature_buckets, 100);
    let root100 = state100.commitment_root;
    assert!(st.anchor_allowed(&root100).unwrap());
    assert!(st.anchor_allowed(&state101.commitment_root).unwrap());

    // Rollback of the 128-output activation is exact at the digest level.
    st.rollback_tip().unwrap();
    assert_eq!(st.state().unwrap(), state100);
    assert_eq!(st.commitment_leaf(0).unwrap(), None);

    // Reattach h=101 then h=102: bucket 2 (three outputs) activates before the
    // new coinbase; both activation batches remain in leaf order.
    connect(&mut st, &body101);
    ts += 120;
    let body102 = seal_plain(&st, ts, 1000, 9, Some(9));
    connect(&mut st, &body102);
    let state102 = st.state().unwrap();
    let expected_leaves = 128 + h2_commitments.len();
    assert_eq!(state102.commitment_leaf_count, expected_leaves as u64);
    for (offset, commitment) in h2_commitments.iter().enumerate() {
        assert_eq!(
            st.commitment_leaf((128 + offset) as u64).unwrap(),
            Some(*commitment)
        );
    }
    // Path API returns 32 sibling digests for every active leaf and the root
    // is independently reproducible with the circuit's compute_merkle_root_v1.
    for index in [0u64, 1, 127, 128, (expected_leaves - 1) as u64] {
        let path = st.commitment_path(index).unwrap().unwrap();
        assert_eq!(path.len(), 32);
        let leaf = st.commitment_leaf(index).unwrap().unwrap();
        let mut current = gram_circuit_v1::native::hash_leaf_v1(
            &p3_val(&gp1),
            &p3_val(&leaf),
        );
        for (level, sibling) in path.iter().enumerate() {
            let sibling = p3_val(sibling);
            let (left, right) = if (index >> level) & 1 == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = gram_circuit_v1::native::hash_node_v1(
                &p3_val(&gp1),
                level as u32,
                &left,
                &right,
            );
        }
        assert_eq!(p3_digest(&current), state102.commitment_root);
    }

    // Count 1 and 128 are accepted by validate_coinbase; 0/129/zero/dup/overflow
    // are rejected through the storage block-validation path too.
    let h = st.tip().unwrap().height + 1;
    let ts_next = ts + 120;
    for count in [1usize, 128] {
        let cb = coinbase_v1(&gp1, h, 0, 700 + count as u64, count, None);
        assert!(gram_pow::validate_coinbase(&cb, &gp1, h, 0).is_ok());
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts_next,
                nonce: 0,
                coinbase: cb,
                transactions: vec![],
            })
            .unwrap();
        assert_eq!(body.coinbase.unwrap().outputs.len(), count);
    }
    for count in [0usize, 129] {
        let mut cb = coinbase_v1(&gp1, h, 0, 800 + count as u64, 1, None);
        if count == 0 {
            cb.outputs.clear();
        } else {
            let template = cb.outputs[0].clone();
            cb.outputs = vec![template; count];
        }
        assert!(gram_pow::validate_coinbase(&cb, &gp1, h, 0).is_err());
        assert!(st
            .seal_next_block(BlockTemplate {
                timestamp: ts_next,
                nonce: 0,
                coinbase: cb,
                transactions: vec![],
            })
            .is_err());
    }
    // Zero value.
    let mut zero_value = coinbase_v1(&gp1, h, 0, 900, 1, None);
    zero_value.outputs[0].value = 0;
    assert!(st
        .seal_next_block(BlockTemplate {
            timestamp: ts_next,
            nonce: 0,
            coinbase: zero_value,
            transactions: vec![],
        })
        .is_err());
    // Duplicate output commitments.
    let dup_output = coinbase_v1(&gp1, h, 0, 901, 1, Some(2));
    let mut dup = dup_output.clone();
    let mut first = dup.outputs[0].clone();
    let mut second = first.clone();
    second.value = 1;
    first.value = 1;
    dup.outputs = vec![first, second]; // same pk/rho/rcm/value -> same commitment
    assert!(st
        .seal_next_block(BlockTemplate {
            timestamp: ts_next,
            nonce: 0,
            coinbase: dup,
            transactions: vec![],
        })
        .is_err());
    // Overflow: values above subsidy+fees are rejected (target a low era-6 block
    // is irrelevant; this uses the header's actual cap via coinbase height).
    let mut overflow = coinbase_v1(&gp1, h, 0, 902, 2, None);
    let cap = overflow.subsidy;
    overflow.outputs[0].value = cap;
    overflow.outputs[1].value = 1;
    assert!(st
        .seal_next_block(BlockTemplate {
            timestamp: ts_next,
            nonce: 0,
            coinbase: overflow,
            transactions: vec![],
        })
        .is_err());
    assert_eq!(st.tip().unwrap().height, 102);
}

fn p3_val(digest: &DigestV1) -> [gram_circuit_v1::types::Val; 12] {
    std::array::from_fn(|i| gram_circuit_v1::types::Val::new(digest[i]))
}

fn p3_digest(field: &[gram_circuit_v1::types::Val; 12]) -> DigestV1 {
    use p3_field::PrimeField32;
    std::array::from_fn(|i| field[i].as_canonical_u32())
}

// ---------------------------------------------------------------------------
// Reorg failpoints, recovery gating, exact branch state
// ---------------------------------------------------------------------------

#[test]
fn reorg_failpoints_coinbase_only_are_atomic_resumable_and_invisible() {
    let cases = [
        ReorgFailpoint::BeforeJournal,
        ReorgFailpoint::AfterJournal,
        ReorgFailpoint::MidDisconnect,
        ReorgFailpoint::AfterDisconnect,
        ReorgFailpoint::MidConnect,
        ReorgFailpoint::BeforeClear,
    ];
    for (case_index, failpoint) in cases.into_iter().enumerate() {
        let db = TempDb::new(&format!("failpoint-{case_index}"));
        let mut st = init_relaxed(&db);
        let mut ts = GENESIS_TIME;
        let mut salt = 20_000u64 + case_index as u64 * 1000;
        for _ in 0..5u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt, 1, None);
            salt += 1;
            connect(&mut st, &body);
        }
        let common = st.tip().unwrap().block_id;
        let common_ts = ts;
        // B branch is built first (and heavier: 8 blocks).
        for _ in 0..8u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt, 2, Some(2));
            salt += 1;
            connect(&mut st, &body);
        }
        let tip_b = st.tip().unwrap().block_id;
        let state_b = st.state().unwrap();
        st.rollback_to(common).unwrap();
        ts = common_ts;
        // A branch is lighter: 5 blocks, so B is the strictly better chain.
        for _ in 0..5u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt, 1, None);
            salt += 1;
            connect(&mut st, &body);
        }
        let tip_a = st.tip().unwrap().block_id;
        let state_a = st.state().unwrap();

        let err = st
            .reorg_to_with_failpoint(common, tip_b, failpoint)
            .unwrap_err();
        assert!(matches!(err, StorageError::Failpoint(_)), "{failpoint:?}: {err:?}");
        drop(st);
        let mut st = open_relaxed(&db);
        if failpoint == ReorgFailpoint::BeforeJournal {
            assert!(!st.recovery_required().unwrap());
            assert!(st.journal().unwrap().is_none());
            assert_eq!(st.tip().unwrap().block_id, tip_a);
            assert_eq!(st.state().unwrap(), state_a);
            assert_eq!(st.resume_reorg().unwrap_err(), StorageError::NoReorgJournal);
            continue;
        }
        assert!(st.recovery_required().unwrap(), "{failpoint:?}");
        assert_eq!(st.tip().unwrap_err(), StorageError::RecoveryRequired);
        assert_eq!(st.state().unwrap_err(), StorageError::RecoveryRequired);
        assert_eq!(st.rollback_tip().unwrap_err(), StorageError::RecoveryRequired);
        let journal = st.journal().unwrap().unwrap();
        assert_eq!(journal.from_tip, tip_a);
        assert_eq!(journal.target_tip, tip_b);
        assert_eq!(journal.common_ancestor, common);
        assert!(st.block_by_id(&tip_b).unwrap().is_some());
        st.resume_reorg().unwrap();
        assert!(st.journal().unwrap().is_none());
        assert_eq!(st.tip().unwrap().block_id, tip_b);
        assert_eq!(st.state().unwrap(), state_b);
        assert!(st.block_by_id(&tip_a).unwrap().is_some());
        drop(st);
        let st = open_relaxed(&db);
        assert_eq!(st.tip().unwrap().block_id, tip_b);
        assert_eq!(st.state().unwrap(), state_b);
    }
}

// ---------------------------------------------------------------------------
// Corrupt undo and pinned-open corruption
// ---------------------------------------------------------------------------

#[test]
fn corrupt_undo_and_truncated_undo_abort_without_state_change() {
    let db = TempDb::new("corrupt-undo");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    for height in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 4000 + height, 1, None);
        connect(&mut st, &body);
    }
    let state_before_last = st.state().unwrap();
    let tip_before_last = st.tip().unwrap();
    ts += 120;
    let last = seal_plain(&st, ts, 4099, 2, Some(2));
    connect(&mut st, &last);
    let tip = st.tip().unwrap();
    let state = st.state().unwrap();
    let raw = st.raw_undo_bytes(&tip.block_id).unwrap().unwrap();
    let undo = UndoBlock::decode_checked(&raw).unwrap();

    let mut corruptions = Vec::new();
    let mut flipped_payload = raw.clone();
    flipped_payload[20] ^= 0x80;
    corruptions.push(flipped_payload);
    let mut flipped_tag = raw.clone();
    let last_index = flipped_tag.len() - 1;
    flipped_tag[last_index] ^= 1;
    corruptions.push(flipped_tag);
    corruptions.push(raw[..raw.len() - 7].to_vec());
    let mut extended = raw.clone();
    extended.push(0);
    corruptions.push(extended);
    let mut bad_len = raw.clone();
    bad_len[9] ^= 1;
    corruptions.push(bad_len);
    for bytes in corruptions {
        st.replace_undo_bytes_for_testing(&tip.block_id, &bytes)
            .unwrap();
        let err = st.rollback_tip().unwrap_err();
        assert!(matches!(err, StorageError::CorruptUndo(_)), "{err:?}");
        assert_eq!(st.tip().unwrap(), tip);
        assert_eq!(st.state().unwrap(), state);
        drop(st);
        let mut reopened = open_relaxed(&db);
        assert_eq!(reopened.tip().unwrap(), tip);
        assert!(matches!(
            reopened.rollback_tip().unwrap_err(),
            StorageError::CorruptUndo(_)
        ));
        st = reopened;
    }
    // Checksum-valid but summary-tampered undo still aborts the transaction.
    let mut tampered = undo.clone();
    tampered.prior_state_root = [0xEE; 64];
    st.replace_undo_bytes_for_testing(&tip.block_id, &tampered.encode_checked())
        .unwrap();
    assert!(matches!(
        st.rollback_tip().unwrap_err(),
        StorageError::CorruptUndo(_)
    ));
    assert_eq!(st.tip().unwrap(), tip);
    assert_eq!(st.state().unwrap(), state);

    st.replace_undo_bytes_for_testing(&tip.block_id, &raw).unwrap();
    let rolled = st.rollback_tip().unwrap();
    assert_eq!(rolled.rolled_back_block, tip.block_id);
    assert_eq!(rolled.prior_tip, tip_before_last.block_id);
    assert_eq!(rolled.prior_height, 3);
    assert_eq!(st.state().unwrap(), state_before_last);
    let genesis_id = st.genesis_header().unwrap().block_id();
    st.rollback_to(genesis_id).unwrap();
    assert_eq!(st.tip().unwrap().height, 0);
    assert_eq!(st.rollback_tip().unwrap_err(), StorageError::CannotRollback);
}

type BytesDef = TableDefinition<'static, &'static [u8], &'static [u8]>;

fn overwrite_row(db: &TempDb, table: &'static str, key: &[u8], value: &[u8]) {
    let raw = Database::create(&db.path).unwrap();
    let txn = raw.begin_write().unwrap();
    {
        let def: BytesDef = TableDefinition::new(table);
        let mut table = txn.open_table(def).unwrap();
        table.insert(key, value).unwrap();
    }
    txn.commit().unwrap();
}

fn read_row(db: &TempDb, table: &'static str, key: &[u8]) -> Option<Vec<u8>> {
    let raw = Database::create(&db.path).unwrap();
    let txn = raw.begin_read().unwrap();
    let def: BytesDef = TableDefinition::new(table);
    match txn.open_table(def) {
        Ok(table) => table.get(key).unwrap().map(|g| g.value().to_vec()),
        Err(_) => None,
    }
}

#[test]
fn open_rejects_corrupted_tip_root_and_genesis_header() {
    let db = TempDb::new("open-corruption");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    for h in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 6000 + h, 1, None);
        connect(&mut st, &body);
    }
    let genesis = st.genesis_header().unwrap();
    let genesis_id = genesis.block_id();
    let tip = st.tip().unwrap();
    drop(st);

    // Corrupt tip state root -> reopen must recompute and reject the summary.
    let saved = read_row(&db, "gram/v2/meta", b"tip.state_root").unwrap();
    overwrite_row(&db, "gram/v2/meta", b"tip.state_root", &[0u8; 64]);
    let err = try_open_relaxed(&db).err().unwrap();
    assert!(
        matches!(err, StorageError::CorruptState(_)),
        "corrupt tip root: {err:?}"
    );
    overwrite_row(&db, "gram/v2/meta", b"tip.state_root", &saved);
    let st = open_relaxed(&db);
    assert_eq!(st.tip().unwrap(), tip);
    drop(st);

    // Corrupt a genesis header timestamp -> open_pinned/identity check rejects.
    let header_bytes = read_row(&db, "gram/v2/headers", &genesis_id).unwrap();
    let mut bad_header = header_bytes.clone();
    bad_header[140] ^= 1;
    overwrite_row(&db, "gram/v2/headers", &genesis_id, &bad_header);
    let err = try_open_relaxed(&db).err().unwrap();
    assert!(
        matches!(err, StorageError::CorruptState(_)),
        "corrupt genesis header: {err:?}"
    );
    overwrite_row(&db, "gram/v2/headers", &genesis_id, &header_bytes);
    let st = Storage::open_pinned(
        &db.path,
        g_main(),
        Some(empty_state_root(&g_main())),
        genesis_id,
    )
    .unwrap();
    assert_eq!(st.tip().unwrap(), tip);
}

#[test]
fn under_mint_does_not_break_supply_invariant_and_burned_is_exact() {
    let db = TempDb::new("under-mint");
    let mut st = init_relaxed(&db);
    let gp1 = st.g_pool1();
    let mut ts = GENESIS_TIME;
    let mut expected_actual = 0u128;
    for h in 1..=8u64 {
        let count = [3usize, 1, 128, 2, 7, 64, 1, 5][(h - 1) as usize];
        let actual = count as u64;
        ts += 120;
        let body = seal_plain(&st, ts, 7000 + h, count, Some(actual));
        connect(&mut st, &body);
        expected_actual += actual as u128;
        let state = st.state().unwrap();
        assert_eq!(state.supply.subsidy_issued, h as u128 * 5_000_000_000);
        assert_eq!(state.supply.coinbase_value, expected_actual);
        assert_eq!(state.supply.burned, state.supply.subsidy_issued - expected_actual);
        assert_eq!(state.supply.fees_charged, 0);
        assert_eq!(state.supply.exit_claims, 0);
        assert_eq!(state.active_and_immature_pool_value, expected_actual);
        assert_eq!(state.total_supply, state.supply.subsidy_issued);
        assert_eq!(state.supply.check_invariant().unwrap(), expected_actual);
        let _ = gp1;
    }
    let state: StateInfo = st.state().unwrap();
    assert!(state.supply.burned > 0);
    // The exact entitlement is recovery of the conservation equation.
    assert_eq!(
        state.supply.coinbase_value + state.supply.burned,
        state.supply.subsidy_issued + state.supply.fees_reminted
    );
}
