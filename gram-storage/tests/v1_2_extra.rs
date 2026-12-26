//! V1-2 extra gates: poison-fork abort (block #1 and #3), MidAbort failpoints,
//! equal-work smaller-id tie-break, multi-output maturity reorg, and anchor
//! ring wraparound at height >= 2000 with rollback-vs-replay.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gram_pow::{
    subsidy_atoms, CoinbaseOutputV1, CoinbaseV1, DigestV1, Header, GENESIS_TIME, KOALA_BEAR_MODULUS,
    MAX_TARGET,
};
use gram_storage::{
    empty_state_root, BlockBody, BlockTemplate, ReorgFailpoint, ReorgPhase, StateInfo, Storage,
    StorageError, ValidationMode,
};
use gram_types::{hash_tagged, Hash};

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}
impl TempDb {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-storage-v12-extra-tests");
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

fn coinbase_v1(
    _gp1: &DigestV1,
    height: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> CoinbaseV1 {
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
            pk: digest_seed("gram/v12/extra/cb-pk", seed, i as u8),
            rho: {
                let d = digest_seed("gram/v12/extra/cb-rho", seed, i as u8);
                [d[0], d[1], d[2], d[3]]
            },
            rcm: {
                let d = digest_seed("gram/v12/extra/cb-rcm", seed, i as u8);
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

fn seal_plain_count(
    st: &Storage,
    timestamp: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> BlockBody {
    let height = st.tip().unwrap().height + 1;
    let coinbase = coinbase_v1(&st.g_pool1(), height, seed, count, actual);
    st.seal_next_block(BlockTemplate {
        timestamp,
        nonce: 0,
        coinbase,
        transactions: vec![],
    })
    .unwrap()
}

fn seal_plain(st: &Storage, timestamp: u64, seed: u64) -> BlockBody {
    seal_plain_count(st, timestamp, seed, 1, None)
}

fn connect(st: &mut Storage, body: &BlockBody) {
    st.connect_block(body).unwrap();
}

// ---------------------------------------------------------------------------
// Poison-fork abort (block #1 and #3) and MidAbort failpoints
// ---------------------------------------------------------------------------

struct PoisonScenario {
    db: TempDb,
    st: Storage,
    common: Hash,
    tip_a: Hash,
    state_a: StateInfo,
    poisoned_tip: Hash,
}

/// Build a 4-block B branch canonical, a 2-block A branch canonical, then
/// re-store a reprocessed B branch from `poison_height` (1 or 3) whose header
/// state root is poisoned and whose descendants are re-parented to it.  All
/// static fields are valid; contextual validation fails only while attaching.
fn build_poison_scenario(tag: &str, poison_height: usize) -> PoisonScenario {
    let db = TempDb::new(tag);
    let mut st = init_relaxed(&db);
    let common = st.genesis_header().unwrap().block_id();
    let mut b_bodies = Vec::new();
    for height in 1..=4u64 {
        let body = seal_plain(&st, GENESIS_TIME + 120 * height, 40_000 + height);
        connect(&mut st, &body);
        b_bodies.push(body);
    }
    st.rollback_to(common).unwrap();
    for height in 1..=2u64 {
        let body = seal_plain(&st, GENESIS_TIME + 120 * height, 50_000 + height);
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();

    assert!(poison_height == 1 || poison_height == 3);
    let mut previous_parent = common;
    let mut poisoned_tip = common;
    for (zero_index, original) in b_bodies.iter().enumerate() {
        let height = zero_index + 1;
        if height < poison_height {
            previous_parent = original.header.block_id();
            continue;
        }
        let mut body = original.clone();
        if height == poison_height {
            body.header.state_root[0] ^= 0x80;
        }
        if height > poison_height {
            body.header.parent_block_id = previous_parent;
        }
        let id = st.store_block(&body).unwrap();
        previous_parent = id;
        poisoned_tip = id;
    }
    PoisonScenario {
        db,
        st,
        common,
        tip_a,
        state_a,
        poisoned_tip,
    }
}

#[test]
fn poison_abort_at_block_1_and_block_3_restores_honest_tip() {
    for (poison_height, tag) in [(1usize, "poison-block1"), (3usize, "poison-block3")] {
        let mut scenario = build_poison_scenario(tag, poison_height);
        let common = scenario.common;
        let target = scenario.poisoned_tip;
        let tip_a = scenario.tip_a;
        let state_a = scenario.state_a.clone();
        let err = scenario.st.reorg_to(common, target).unwrap_err();
        let message = err.to_string();
        assert!(matches!(err, StorageError::InvalidBlock(_)), "{tag}: {err:?}");
        assert!(message.contains("poison"), "{tag}: {message}");
        assert!(message.contains("restored"), "{tag}: {message}");
        assert!(message.contains("state root mismatch"), "{tag}: {message}");
        assert_eq!(scenario.st.tip().unwrap().block_id, tip_a, "{tag}");
        assert_eq!(scenario.st.state().unwrap(), state_a, "{tag}");
        assert!(scenario.st.journal().unwrap().is_none(), "{tag}");
        assert!(!scenario.st.recovery_required().unwrap(), "{tag}");
        assert!(scenario.st.block_by_id(&target).unwrap().is_some(), "{tag}");
        assert!(scenario.st.block_by_id(&tip_a).unwrap().is_some(), "{tag}");
    }
}

#[test]
fn poison_abort_mid_disconnect_or_mid_reattach_resumes_to_original_tip() {
    for (failpoint, expected_phase, tag) in [
        (
            ReorgFailpoint::MidAbortDisconnect,
            ReorgPhase::AbortDisconnecting,
            "poison-crash-disconnect",
        ),
        (
            ReorgFailpoint::MidAbortReattach,
            ReorgPhase::AbortReattaching,
            "poison-crash-reattach",
        ),
    ] {
        let mut scenario = build_poison_scenario(tag, 3);
        let common = scenario.common;
        let target = scenario.poisoned_tip;
        let tip_a = scenario.tip_a;
        let state_a = scenario.state_a.clone();
        let err = scenario
            .st
            .reorg_to_with_failpoint(common, target, failpoint)
            .unwrap_err();
        assert!(matches!(err, StorageError::Failpoint(_)), "{tag}: {err:?}");
        let journal = scenario.st.journal().unwrap().unwrap();
        assert_eq!(journal.phase, expected_phase, "{tag}");
        assert_eq!(journal.from_tip, tip_a, "{tag}");
        drop(scenario.st);
        let mut st = open_relaxed(&scenario.db);
        assert!(st.recovery_required().unwrap(), "{tag}");
        assert_eq!(st.tip().unwrap_err(), StorageError::RecoveryRequired);
        let resumed = st.resume_reorg().unwrap_err();
        let message = resumed.to_string();
        assert!(matches!(resumed, StorageError::InvalidBlock(_)), "{tag}: {resumed:?}");
        assert!(message.contains("poison"), "{tag}: {message}");
        assert_eq!(st.tip().unwrap().block_id, tip_a, "{tag}");
        assert_eq!(st.state().unwrap(), state_a, "{tag}");
        assert!(st.journal().unwrap().is_none(), "{tag}");
        drop(st);
        let st = open_relaxed(&scenario.db);
        assert_eq!(st.tip().unwrap().block_id, tip_a, "{tag}");
        assert_eq!(st.state().unwrap(), state_a, "{tag}");
    }
}

// ---------------------------------------------------------------------------
// Equal-work smaller block_id tie-break
// ---------------------------------------------------------------------------

#[test]
fn equal_work_smaller_block_id_wins_and_larger_equal_work_is_rejected() {
    let db = TempDb::new("reorg-equal-work");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    let mut canonical = Vec::new();
    for height in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 40_000 + height);
        connect(&mut st, &body);
        canonical.push(body);
    }
    let common = canonical[0].header.block_id();
    let from_tip = canonical[2].header.block_id();
    let tip_before = st.tip().unwrap();
    let state_before = st.state().unwrap();

    // Lower work branch rejected.
    let mut lower = canonical[1].clone();
    lower.header.parent_block_id = common;
    lower.header.target = MAX_TARGET;
    lower.header.nonce = 9;
    let lower_tip = st.store_block(&lower).unwrap();
    let err = st.begin_reorg(common, lower_tip).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("work")),
        "{err:?}"
    );

    // Equal work with a lexicographically larger target tip id: rejected.
    let mut equal2 = canonical[1].clone();
    equal2.header.parent_block_id = common;
    equal2.header.target = canonical[1].header.target;
    equal2.header.nonce = 11;
    let equal2_id = equal2.header.block_id();
    let mut equal3 = canonical[2].clone();
    equal3.header.parent_block_id = equal2_id;
    equal3.header.target = canonical[2].header.target;
    let mut chosen = None;
    for nonce in 0..1_000_000u64 {
        equal3.header.nonce = nonce;
        if equal3.header.block_id() > from_tip {
            chosen = Some(nonce);
            break;
        }
    }
    equal3.header.nonce = chosen.expect("find larger-id equal-work target");
    let equal_tip = st.store_block(&equal3).unwrap();
    let equal2_id2 = st.store_block(&equal2).unwrap();
    assert_eq!(equal3.header.parent_block_id, equal2_id2);
    assert!(equal_tip > from_tip);
    let err = st.begin_reorg(common, equal_tip).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("work")),
        "{err:?}"
    );
    assert!(st.journal().unwrap().is_none());
    assert_eq!(st.tip().unwrap(), tip_before);
    assert_eq!(st.state().unwrap(), state_before);

    // Equal work with a lexicographically smaller target id: the spec winner
    // must switch tips cleanly.  Build the valid competing two-block branch in
    // an independent database with the same genesis and timestamps.
    let db_alt = TempDb::new("reorg-equal-smaller");
    let mut other = init_relaxed(&db_alt);
    connect(&mut other, &canonical[0]);
    let alt2 = seal_plain(&other, GENESIS_TIME + 240, 50_002);
    connect(&mut other, &alt2);
    let mut smaller = None;
    for salt in 50_003..50_200u64 {
        let candidate = seal_plain(&other, GENESIS_TIME + 360, salt);
        if candidate.header.block_id() < from_tip {
            smaller = Some(candidate);
            break;
        }
    }
    let alt3 = smaller.expect("find smaller-id equal-work target");
    connect(&mut other, &alt3);
    let alt2_id = st.store_block(&alt2).unwrap();
    assert_eq!(alt3.header.parent_block_id, alt2_id);
    let alt_tip = st.store_block(&alt3).unwrap();
    assert!(alt_tip < from_tip);
    assert_ne!(alt_tip, from_tip);
    st.begin_reorg(common, alt_tip).unwrap();
    assert!(st.journal().unwrap().is_some());
    st.resume_reorg().unwrap();
    assert_eq!(st.tip().unwrap().block_id, alt_tip);
    assert_eq!(st.state().unwrap(), other.state().unwrap());
    assert!(st.journal().unwrap().is_none());
}

// ---------------------------------------------------------------------------
// h > 100 variable multi-output maturity reorg
// ---------------------------------------------------------------------------

#[test]
fn multi_output_maturity_reorg_restores_each_branch_exactly() {
    let db = TempDb::new("multi-output-reorg");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    // h1 has 128 outputs; h2/h3/h4 have 3/2/64; the rest have one.
    let counts = [128usize, 3, 2, 64];
    let mut salt = 70_000u64;
    for height in 1..=101u64 {
        let count = if height <= 4 {
            counts[(height - 1) as usize]
        } else {
            1
        };
        ts += 120;
        let body = seal_plain_count(&st, ts, salt, count, Some(count as u64));
        salt += 1;
        connect(&mut st, &body);
    }
    let common = st.tip().unwrap().block_id;
    let common_ts = ts;
    let state_common = st.state().unwrap();
    // h101 activated h1's 128 outputs.
    assert_eq!(state_common.commitment_leaf_count, 128);

    // B branch: four blocks 102..105 with multi-output coinbases 7/5/9/2.
    let mut ts_b = common_ts;
    let b_counts = [7usize, 5, 9, 2];
    for (index, count) in b_counts.iter().enumerate() {
        ts_b += 120;
        let body = seal_plain_count(
            &st,
            ts_b,
            salt,
            *count,
            Some(*count as u64),
        );
        salt += 1;
        connect(&mut st, &body);
        if index == 1 {
            // h103 activates h3's 2 outputs; 128(h1)+3(h2)+2(h3)=133.
            let s = st.state().unwrap();
            assert_eq!(s.height, 103);
            assert_eq!(s.commitment_leaf_count, 133);
        }
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();
    assert_eq!(state_b.height, 105);
    // h102 activates h2(3), h103 h3(2), h104 h4(64), h105 h5(1).
    assert_eq!(state_b.commitment_leaf_count, 128 + 3 + 2 + 64 + 1);

    st.rollback_to(common).unwrap();
    assert_eq!(st.state().unwrap(), state_common);
    // A branch: two blocks 102..103 with multi-output coinbases 4/6.
    let mut ts_a = common_ts;
    for count in [4usize, 6] {
        ts_a += 120;
        let body = seal_plain_count(&st, ts_a, salt, count, Some(count as u64));
        salt += 1;
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();
    assert_eq!(state_a.height, 103);
    assert_eq!(state_a.commitment_leaf_count, 128 + 3 + 2);

    let outcome = st.reorg_to(common, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.target_tip, tip_b);
    assert_eq!(outcome.rolled_back, 2);
    assert_eq!(outcome.attached, 4);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);

    // Manual rollback to common must exactly remove the variable activation
    // batches, and replaying B through the journal must reproduce state_b.
    st.rollback_to(common).unwrap();
    assert_eq!(st.state().unwrap(), state_common);
    assert_eq!(st.commitment_leaf(128).unwrap(), None);
    let outcome = st.reorg_to(common, tip_b).unwrap();
    assert_eq!(outcome.attached, 4);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    assert_eq!(st.commitment_leaf(128 + 3 + 2 + 64).unwrap().is_some(), true);
}

// ---------------------------------------------------------------------------
// Anchor ring wraparound at height >= 2000 with rollback vs replay
// ---------------------------------------------------------------------------

#[test]
fn anchor_ring_wraparound_2000_and_rollback_vs_replay() {
    let db = TempDb::new("anchor-wrap");
    let mut st = init_relaxed(&db);
    let genesis_state = st.state().unwrap();
    let root0 = genesis_state.commitment_root;
    let mut ts = GENESIS_TIME;
    let mut salt = 200_000u64;
    let mut root101 = [0u32; 12];
    let mut root102 = [0u32; 12];
    let mut root2000 = [0u32; 12];
    let mut final_state = None;
    for height in 1..=2101u64 {
        ts += 120;
        let body = seal_plain(&st, ts, salt);
        salt += 1;
        if height == 2101 {
            let s_before = st.state().unwrap();
            connect(&mut st, &body);
            let state2101 = st.state().unwrap();
            assert_eq!(state2101.height, 2101);
            // Next block is h=2102; its parent window is heights 102..=2101.
            // Ring slot 101 was overwritten at h=2101, so the unique
            // height-101 root is now out of the window, as is the repeated
            // empty root from genesis/early heights.  Heights 102 and 2000
            // are still present by construction of the 2,000-slot ring.
            assert!(!st.anchor_allowed(&root0).unwrap(), "empty root evicted");
            assert!(!st.anchor_allowed(&root101).unwrap(), "height-101 root evicted");
            assert!(st.anchor_allowed(&root102).unwrap(), "height-102 root retained");
            assert!(st.anchor_allowed(&root2000).unwrap(), "height-2000 root retained");
            assert!(st.anchor_allowed(&state2101.commitment_root).unwrap());
            // Rollback h2101 and replay the identical body: exact state match.
            st.rollback_tip().unwrap();
            assert_eq!(st.state().unwrap(), s_before);
            connect(&mut st, &body);
            assert_eq!(st.state().unwrap(), state2101);
            final_state = Some(state2101);
            continue;
        }
        connect(&mut st, &body);
        if height == 101 {
            root101 = st.state().unwrap().commitment_root;
        }
        if height == 102 {
            root102 = st.state().unwrap().commitment_root;
        }
        if height == 2000 {
            root2000 = st.state().unwrap().commitment_root;
            assert_eq!(st.state().unwrap().height, 2000);
            // The slot-0 overwrite happened; the ring root is no longer the
            // genesis one because height 2000's non-empty root replaced it.
            assert_ne!(st.state().unwrap().anchor_ring_root, genesis_state.anchor_ring_root);
            assert_ne!(root2000, root0, "first activation happened at h=101");
        }
    }
    let final_state = final_state.unwrap();
    assert_eq!(st.state().unwrap(), final_state);
    assert_ne!(final_state.anchor_ring_root, genesis_state.anchor_ring_root);
    assert_eq!(final_state.total_supply, final_state.supply.subsidy_issued);
}
