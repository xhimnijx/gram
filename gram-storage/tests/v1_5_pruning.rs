//! V1-5 storage tests: O(1) index parity and additive pruning modes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gram_pow::{
    note_commitment_v1, subsidy_atoms, CoinbaseOutputV1, CoinbaseV1, DigestV1, Header,
    GENESIS_TIME, KOALA_BEAR_MODULUS, MAX_TARGET,
};
use gram_storage::{
    empty_state_root, BlockBody, BlockTemplate, PruneMode, Storage, StorageError, ValidationMode,
};
use gram_types::{hash_tagged, Hash};

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}
impl TempDb {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-storage-v15-tests");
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

fn open_mode(db: &TempDb, mode: PruneMode) -> Result<Storage, StorageError> {
    let g = g_main();
    Storage::open_with_mode_and_prune(
        &db.path,
        g,
        Some(empty_state_root(&g)),
        ValidationMode::SkipPow,
        mode,
    )
}

fn init_mode(db: &TempDb, mode: PruneMode) -> Storage {
    let g = g_main();
    let mut st = open_mode(db, mode).unwrap();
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

fn coinbase_v1(height: u64, seed: u64, count: usize, actual: Option<u64>) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    let total = actual.unwrap_or(subsidy);
    assert!((1..=128).contains(&count));
    assert!(total >= count as u64 && total <= subsidy);
    let mut values = vec![1u64; count];
    values[count - 1] = total - (count as u64 - 1);
    let outputs = values
        .into_iter()
        .enumerate()
        .map(|(i, value)| CoinbaseOutputV1 {
            value,
            pk: digest_seed("gram/v15/test/cb-pk", seed, i as u8),
            rho: {
                let d = digest_seed("gram/v15/test/cb-rho", seed, i as u8);
                [d[0], d[1], d[2], d[3]]
            },
            rcm: {
                let d = digest_seed("gram/v15/test/cb-rcm", seed, i as u8);
                [d[0], d[1], d[2], d[3]]
            },
        })
        .collect();
    CoinbaseV1 {
        version: 1,
        height,
        subsidy,
        fees_total: 0,
        outputs,
    }
}

fn seal_plain(
    st: &Storage,
    timestamp: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> BlockBody {
    let height = st.tip().unwrap().height + 1;
    let coinbase = coinbase_v1(height, seed, count, actual);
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

fn coinbase_commitments(gp1: &DigestV1, body: &BlockBody) -> Vec<DigestV1> {
    body.coinbase
        .as_ref()
        .unwrap()
        .outputs
        .iter()
        .map(|output| {
            note_commitment_v1(gp1, output.value, &output.pk, &output.rho, &output.rcm).unwrap()
        })
        .collect()
}

#[derive(Default)]
struct LegacyIndex {
    active: HashSet<DigestV1>,
    immature: HashMap<DigestV1, u64>,
    txids: BTreeSet<Hash>,
}

fn legacy_index(st: &Storage) -> LegacyIndex {
    let tip = st.tip().unwrap();
    let state = st.state().unwrap();
    let gp1 = st.g_pool1();
    let mut out = LegacyIndex::default();
    for index in 0..state.commitment_leaf_count {
        let leaf = st.commitment_leaf(index).unwrap().unwrap();
        assert!(out.active.insert(leaf), "duplicate active leaf");
    }
    let lower = tip.height.saturating_sub(99).max(1);
    for height in lower..=tip.height {
        let id = st.block_id_at_height(height).unwrap().unwrap();
        let body = st.load_stripped_block(&id).unwrap();
        for cm in coinbase_commitments(&gp1, &body) {
            *out.immature.entry(cm).or_insert(0) += 1;
        }
        for tx in &body.transactions {
            assert!(out.txids.insert(tx.txid().unwrap()));
        }
    }
    out
}

fn assert_index_parity(st: &Storage, all_commitments: &[DigestV1], txid_candidates: &[Hash]) {
    let legacy = legacy_index(st);
    let mut summed = 0u64;
    for commitment in all_commitments {
        let active = st.is_active_commitment(commitment).unwrap();
        let expected_active = legacy.active.contains(commitment);
        assert_eq!(active, expected_active, "active index parity");
        let count = st.immature_commitment_count(commitment).unwrap();
        let expected_count = legacy.immature.get(commitment).copied().unwrap_or(0);
        assert_eq!(count, expected_count, "immature refcount parity");
        assert_eq!(
            st.is_known_commitment(commitment).unwrap(),
            expected_active || expected_count > 0,
            "known commitment parity"
        );
        summed += count;
    }
    assert_eq!(summed, legacy.immature.values().copied().sum::<u64>());
    for txid in txid_candidates {
        assert_eq!(
            st.is_confirmed_txid(txid).unwrap(),
            legacy.txids.contains(txid),
            "confirmed txid parity"
        );
    }
    // Coinbase ids are deliberately not in the regular-txid confirmation index.
    let tip = st.tip().unwrap();
    let tip_body = st.load_full_block(&tip.block_id).unwrap();
    let cb_id = tip_body.coinbase.as_ref().unwrap().coinbase_id().unwrap();
    assert!(!st.is_confirmed_txid(&cb_id).unwrap());
}

#[test]
fn index_parity_128_output_coinbases_immature_buckets_active_leaves_and_multi_branch_reorg() {
    let db = TempDb::new("index-parity");
    let mut st = init_mode(&db, PruneMode::Archive);
    let gp1 = st.g_pool1();
    let counts = [128usize, 3, 2, 64];
    let mut all_commitments: Vec<DigestV1> = Vec::new();
    let mut ts = GENESIS_TIME;
    let mut salt = 10_000u64;
    for height in 1..=102u64 {
        let count = if height <= 4 {
            counts[(height - 1) as usize]
        } else if height >= 101 {
            [5usize, 7][(height - 101) as usize]
        } else {
            1
        };
        ts += 120;
        let body = seal_plain(&st, ts, salt, count, Some(count as u64));
        all_commitments.extend(coinbase_commitments(&gp1, &body));
        salt += 1;
        connect(&mut st, &body);
    }
    let common = st.block_id_at_height(102).unwrap().unwrap();
    let state_common = st.state().unwrap();
    assert!(state_common.commitment_leaf_count >= 128);
    assert_index_parity(&st, &all_commitments, &[]);
    // Every active leaf is not counted as immature; a 128-output bucket was
    // rolled into active leaves at h=101 and every output must be indexed.
    let legacy = legacy_index(&st);
    assert_eq!(legacy.active.len() as u64, state_common.commitment_leaf_count);
    let immature_keys: HashSet<DigestV1> = legacy.immature.keys().copied().collect();
    assert!(legacy.active.is_disjoint(&immature_keys));
    assert_eq!(legacy.active.len(), 131);
    assert_eq!(legacy.immature.values().copied().sum::<u64>(), 174);

    // Multi-branch reorg with variable coinbase cardinalities.
    let mut ts_b = ts;
    let mut b_commitments = Vec::new();
    for count in [64usize, 3, 128, 2, 7, 1] {
        ts_b += 120;
        let body = seal_plain(&st, ts_b, salt, count, Some(count as u64));
        let cms = coinbase_commitments(&gp1, &body);
        all_commitments.extend(cms.clone());
        b_commitments.extend(cms);
        salt += 1;
        connect(&mut st, &body);
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();
    assert_index_parity(&st, &all_commitments, &[]);
    st.rollback_to(common).unwrap();
    assert_eq!(st.state().unwrap(), state_common);
    // Every output of branch B is gone from both O(1) indexes after rollback.
    for cm in &b_commitments {
        assert!(!st.is_active_commitment(cm).unwrap());
        assert_eq!(st.immature_commitment_count(cm).unwrap(), 0);
        assert!(!st.is_known_commitment(cm).unwrap());
    }
    let mut ts_a = GENESIS_TIME + 120 * 102;
    let mut a_commitments = Vec::new();
    for count in [2usize, 64, 5] {
        ts_a += 120;
        let body = seal_plain(&st, ts_a, salt, count, Some(count as u64));
        let cms = coinbase_commitments(&gp1, &body);
        all_commitments.extend(cms.clone());
        a_commitments.extend(cms);
        salt += 1;
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();
    assert_eq!(st.state().unwrap(), state_a);
    assert_index_parity(&st, &all_commitments, &[]);
    let outcome = st.reorg_to(common, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.target_tip, tip_b);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    assert_index_parity(&st, &all_commitments, &[]);
    for cm in &a_commitments {
        assert!(!st.is_active_commitment(cm).unwrap());
        assert_eq!(st.immature_commitment_count(cm).unwrap(), 0);
    }
    for cm in &b_commitments {
        let legacy_after = legacy_index(&st);
        let active = legacy_after.active.contains(cm);
        let count = legacy_after.immature.get(cm).copied().unwrap_or(0);
        assert_eq!(st.is_active_commitment(cm).unwrap(), active);
        assert_eq!(st.immature_commitment_count(cm).unwrap(), count);
        assert!(active || count > 0, "every B-branch output is live on B");
    }
    // Roll back to common and replay B: index parity again after each state.
    st.rollback_to(common).unwrap();
    assert_eq!(st.state().unwrap(), state_common);
    assert_index_parity(&st, &all_commitments, &[]);
    st.reorg_to(common, tip_b).unwrap();
    assert_eq!(st.state().unwrap(), state_b);
    assert_index_parity(&st, &all_commitments, &[]);
}

fn check_pruned_mode(mode: PruneMode) {
    let db = TempDb::new("prune-mode");
    let mut st = init_mode(&db, mode);
    let gp1 = st.g_pool1();
    let body1 = seal_plain(&st, GENESIS_TIME + 120, 50_001, 2, Some(2));
    let id1 = body1.header.block_id();
    let coinbase1 = body1.coinbase.clone();
    connect(&mut st, &body1);
    let mut ts = GENESIS_TIME + 120;
    for height in 2..=2051u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 50_000 + height, 1, None);
        connect(&mut st, &body);
    }
    let state2051 = st.state().unwrap();
    let tip2051 = st.tip().unwrap();
    ts += 120;
    let body2052 = seal_plain(&st, ts, 60_052, 1, None);
    connect(&mut st, &body2052);
    let state2052 = st.state().unwrap();
    let tip2052 = st.tip().unwrap();
    assert_eq!(st.prune_mode(), mode);
    assert_eq!(st.pruned_below().unwrap(), 53);
    assert_eq!(st.block_id_at_height(1).unwrap(), Some(id1));
    assert!(st.is_pruned(&id1).unwrap());
    assert!(!st.is_pruned(&tip2052.block_id).unwrap());
    assert!(st.is_height_pruned(1).unwrap());
    assert!(!st.is_height_pruned(53).unwrap());
    assert!(!st.is_height_pruned(0).unwrap());
    assert_eq!(
        st.load_full_block(&id1).unwrap_err(),
        StorageError::Pruned
    );
    match mode {
        PruneMode::Proofs { keep_blocks } => {
            assert_eq!(keep_blocks, 2000);
            let stripped = st.load_stripped_block(&id1).unwrap();
            assert_eq!(stripped.header, body1.header);
            assert_eq!(stripped.coinbase, coinbase1);
            assert_eq!(stripped.transactions, body1.transactions);
            assert_eq!(
                st.block_by_id(&id1).unwrap().unwrap().transactions,
                body1.transactions
            );
            assert_eq!(st.header_by_id(&id1).unwrap().unwrap(), body1.header);
            // A retained block still loads full.
            let recent = st.load_full_block(&tip2052.block_id).unwrap();
            assert_eq!(recent.transactions, body2052.transactions);
        }
        PruneMode::Consensus { keep_blocks } => {
            assert_eq!(keep_blocks, 2000);
            assert_eq!(
                st.load_stripped_block(&id1).unwrap_err(),
                StorageError::Pruned
            );
            assert_eq!(st.block_by_id(&id1).unwrap(), None);
            // Header remains, and all consensus state/supply is intact.
            assert_eq!(st.header_by_id(&id1).unwrap().unwrap(), body1.header);
            let retained = st.load_full_block(&tip2052.block_id).unwrap();
            assert_eq!(retained.transactions, body2052.transactions);
        }
        PruneMode::Archive => unreachable!(),
    }
    assert_eq!(st.state().unwrap(), state2052);
    let _ = gp1;

    // Rollback deeper than the persisted floor is rejected before mutation.
    let pruned_ancestor = st.block_id_at_height(52).unwrap().unwrap();
    let before = st.state().unwrap();
    assert_eq!(
        st.rollback_to(pruned_ancestor).unwrap_err(),
        StorageError::PrunedHistory
    );
    assert_eq!(st.tip().unwrap(), tip2052);
    assert_eq!(st.state().unwrap(), before);
    // Allowed one-block rollback and replay are exact; floor stays 53.
    let rolled = st.rollback_tip().unwrap();
    assert_eq!(rolled.prior_tip, tip2051.block_id);
    assert_eq!(st.tip().unwrap(), tip2051);
    assert_eq!(st.state().unwrap(), state2051);
    connect(&mut st, &body2052);
    assert_eq!(st.tip().unwrap(), tip2052);
    assert_eq!(st.state().unwrap(), state2052);
    assert_eq!(st.pruned_below().unwrap(), 53);

    // Reopen with the same mode works; a different mode is a clean error and
    // never changes the persisted rows/mode.
    drop(st);
    let st = open_mode(&db, mode).unwrap();
    assert_eq!(st.prune_mode(), mode);
    assert_eq!(st.pruned_below().unwrap(), 53);
    assert!(st.is_pruned(&id1).unwrap());
    assert_eq!(st.state().unwrap(), state2052);
    drop(st);
    let other = match mode {
        PruneMode::Proofs { .. } => PruneMode::Consensus { keep_blocks: 2000 },
        PruneMode::Consensus { .. } => PruneMode::Archive,
        PruneMode::Archive => unreachable!(),
    };
    assert_eq!(
        open_mode(&db, other).err().unwrap(),
        StorageError::PruneModeMismatch
    );
    assert_eq!(
        open_mode(&db, PruneMode::Archive).err().unwrap(),
        StorageError::PruneModeMismatch
    );
    // Opening with same mode again still works after failed attempts.
    let st = open_mode(&db, mode).unwrap();
    assert_eq!(st.tip().unwrap(), tip2052);
}

#[test]
fn pruning_modes_floor_errors_and_archive_noop() {
    for invalid in [
        PruneMode::Proofs { keep_blocks: 1999 },
        PruneMode::Consensus { keep_blocks: 0 },
    ] {
        let db = TempDb::new("prune-floor");
        let err = open_mode(&db, invalid).err().unwrap();
        assert!(
            matches!(err, StorageError::InvalidInput(_)),
            "below-floor mode must be rejected: {err:?}"
        );
    }
    // Archive is the default, never prunes, and has no rollback floor.
    let db = TempDb::new("prune-archive");
    let mut st = init_mode(&db, PruneMode::Archive);
    let mut ts = GENESIS_TIME;
    for height in 1..=5u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 70_000 + height, 1, None);
        connect(&mut st, &body);
    }
    let out = st.prune().unwrap();
    assert_eq!(out.mode, PruneMode::Archive);
    assert_eq!(out.pruned_below, 0);
    assert_eq!(out.blocks_pruned, 0);
    let id1 = st.block_id_at_height(1).unwrap().unwrap();
    assert!(!st.is_pruned(&id1).unwrap());
    assert!(st.load_full_block(&id1).is_ok());
    assert!(st.load_stripped_block(&id1).is_ok());
    assert_eq!(st.pruned_below().unwrap(), 0);
    drop(st);
    // A pre-existing/open Archive DB refuses to silently become Proofs.
    assert_eq!(
        open_mode(&db, PruneMode::Proofs { keep_blocks: 2000 }).err().unwrap(),
        StorageError::PruneModeMismatch
    );
}

#[test]
fn pruning_proofs_mode_2052_blocks_strips_old_and_rolls_back_at_floor() {
    check_pruned_mode(PruneMode::Proofs { keep_blocks: 2000 });
}

#[test]
fn pruning_consensus_mode_2052_blocks_drops_old_bodies_and_rolls_back_at_floor() {
    check_pruned_mode(PruneMode::Consensus { keep_blocks: 2000 });
}

#[test]
fn rollback_to_rejects_side_branch_and_missing_targets_before_mutation_and_queries_fail_closed() {
    let db = TempDb::new("rollback-to-canonical");
    let mut st = init_mode(&db, PruneMode::Archive);
    let mut ts = GENESIS_TIME;
    let mut salt = 300_000u64;
    for _ in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, salt, 1, None);
        salt += 1;
        connect(&mut st, &body);
    }
    let common_id = st.block_id_at_height(3).unwrap().unwrap();
    let common_ts = ts;

    // Side branch B (4 blocks, heights 4..=7).
    for _ in 0..4u64 {
        ts += 120;
        let body = seal_plain(&st, ts, salt, 1, None);
        salt += 1;
        connect(&mut st, &body);
    }
    let tip_b = st.tip().unwrap().block_id;
    assert_eq!(st.tip().unwrap().height, 7);
    st.rollback_to(common_id).unwrap();
    assert_eq!(st.tip().unwrap().height, 3);

    // Canonical branch A (2 blocks, heights 4..=5).
    ts = common_ts;
    for _ in 0..2u64 {
        ts += 120;
        let body = seal_plain(&st, ts, salt, 1, None);
        salt += 1;
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();
    assert_eq!(st.tip().unwrap().height, 5);
    assert_ne!(tip_a, tip_b);

    let header4_a = st.block_id_at_height(4).unwrap();
    // Close redb before copying/reading raw files so the test also works on
    // Windows (an open database may hold an exclusive byte-range lock).
    // Reopening runs the additive schema bootstrap (a no-op redb transaction),
    // so compare against a closed byte-copy that is put through the same
    // one-open cycle rather than against the pre-reopen bytes.
    drop(st);
    let snapshot = TempDb::new("rollback-to-snapshot");
    fs::copy(&db.path, &snapshot.path).unwrap();
    let mut st = open_mode(&db, PruneMode::Archive).unwrap();

    // A persisted side-branch block exists but is not the canonical ancestor.
    // rollback_to must reject it before any rollback_tip transaction.
    let err = st.rollback_to(tip_b).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("ancestor")),
        "side branch target must be InvalidInput: {err:?}"
    );
    assert_eq!(st.tip().unwrap().block_id, tip_a);
    assert_eq!(st.state().unwrap(), state_a);
    assert_eq!(st.block_id_at_height(4).unwrap(), header4_a);
    drop(st);
    let snap = open_mode(&snapshot, PruneMode::Archive).unwrap();
    drop(snap);
    assert_eq!(
        fs::read(&db.path).unwrap(),
        fs::read(&snapshot.path).unwrap(),
        "failed rollback_to mutated redb"
    );
    drop(snapshot);
    // Prepare a fresh closed byte-copy for the missing-target check.
    let snapshot_missing = TempDb::new("rollback-to-snapshot-missing");
    fs::copy(&db.path, &snapshot_missing.path).unwrap();
    let mut st = open_mode(&db, PruneMode::Archive).unwrap();

    // A missing target is rejected as PrunedHistory before any mutation too.
    let missing = [0xABu8; 64];
    assert_eq!(
        st.rollback_to(missing).unwrap_err(),
        StorageError::PrunedHistory
    );
    assert_eq!(st.tip().unwrap().block_id, tip_a);
    assert_eq!(st.state().unwrap(), state_a);
    drop(st);
    let snap_missing = open_mode(&snapshot_missing, PruneMode::Archive).unwrap();
    drop(snap_missing);
    assert_eq!(
        fs::read(&db.path).unwrap(),
        fs::read(&snapshot_missing.path).unwrap(),
        "missing-target rollback_to mutated redb"
    );
    drop(snapshot_missing);
    let mut st = open_mode(&db, PruneMode::Archive).unwrap();

    // While a reorg journal is active the O(1) canonical queries must fail
    // closed with RecoveryRequired instead of reading cursor state.
    st.begin_reorg(common_id, tip_b).unwrap();
    let zero_cm = [0u32; 12];
    let zero_txid = [0u8; 64];
    assert_eq!(
        st.is_active_commitment(&zero_cm).unwrap_err(),
        StorageError::RecoveryRequired
    );
    assert_eq!(
        st.immature_commitment_count(&zero_cm).unwrap_err(),
        StorageError::RecoveryRequired
    );
    assert_eq!(
        st.is_known_commitment(&zero_cm).unwrap_err(),
        StorageError::RecoveryRequired
    );
    assert_eq!(
        st.is_confirmed_txid(&zero_txid).unwrap_err(),
        StorageError::RecoveryRequired
    );
    // Finish the journal so the test does not leave recovery state behind.
    st.resume_reorg().unwrap();
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert!(st.journal().unwrap().is_none());
}
