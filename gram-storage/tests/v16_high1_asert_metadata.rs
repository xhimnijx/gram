//! Pass B1 / HIGH-1 public-API regression: per-header ASERT metadata must
//! survive orphan storage, journaled reorg/cascade onto competing branches,
//! and storage reopen, on both branches.
//!
//! Public observability note: `TABLE_HEADER_ASERT` rows are internal and there
//! is no public ASERT-metadata getter at this base. The test therefore uses
//! only public Storage APIs and checks the behavioural contract:
//!   * `next_target()` after a reorg/open must equal the exact ASERT target
//!     for the current branch's own Block-1 timestamp;
//!   * a child block produced for that branch by an independent source
//!     Storage (with the exact branch-specific target) must be accepted by
//!     `connect_block()` after the orphan cascade/reorg and after reopen.
//! Branches A and B intentionally use different Block-1 timestamps, so their
//! block-1 ASERT anchors (and every height>=2 target) differ. B's bodies
//! B2..B17 are stored as orphans BEFORE B1 exists; B1 is stored afterwards,
//! then `begin_reorg`+`resume_reorg` attaches the B branch. A's B branch rows
//! and later A side-branch rows are exercised in both directions, and the
//! storage is dropped/reopened between steps.
//!
//! Era-2 anchor coverage limit: the fixed Era-2 anchor height is 1,051,200.
//! Reaching it requires >1,051,200 real state transitions/bodies and is not
//! practical in this fast integration test; this test covers the persisted
//! per-block metadata (Block-1 timestamp) across competing branches, orphan
//! store, reorg cascade and reopen at low heights where the target formula is
//! deterministic and branch-dependent.
//!
//! Feature note: this integration test file is auto-discovered, while the
//! existing multi-block gram-storage tests declare `required-features =
//! ["test-utils"]` in Cargo.toml. The full ASERT branch test below therefore
//! uses the same `ValidationMode::SkipPow` / `open_with_mode_and_prune` APIs
//! as those existing tests and is compiled only with `--features test-utils`.
//! A small default-feature smoke test exercises the strict public
//! `Storage::open_with_prune` / `Storage::open` surface without `test-utils`,
//! so `cargo test -p gram-storage --test v16_high1_asert_metadata` also
//! compiles and runs with default features. No frozen source is changed.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "test-utils")]
use gram_pow::{
    asert_target, subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET,
};
#[cfg(feature = "test-utils")]
use gram_storage::{BlockBody, BlockTemplate, ValidationMode};
use gram_storage::{PruneMode, Storage};

static NEXT_DB: AtomicU64 = AtomicU64::new(1);

struct TempStorage {
    path: PathBuf,
}

impl TempStorage {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let id = NEXT_DB.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gram-v16-asert-{label}-{}-{nanos}-{id}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Open the SkipPow test storage (same genesis for every branch), initializing
/// genesis only if the file is new. Existing files are reopened without
/// reinitializing, which is how persistence across restart is tested.
#[cfg(feature = "test-utils")]
fn open_or_init_genesis(path: &PathBuf, g: [u8; 64]) -> Storage {
    let mut storage = Storage::open_with_mode_and_prune(
        path,
        g,
        None,
        ValidationMode::SkipPow,
        PruneMode::Archive,
    )
    .expect("open SkipPow archive storage");
    if !storage.initialized().expect("initialized flag") {
        let genesis_time = 1_800_000_000u64;
        let header = Header::new(
            g,
            0,
            [0u8; 64],
            genesis_time,
            MAX_TARGET,
            storage.empty_state_root(),
            tx_merkle_root(&[]),
        );
        storage
            .initialize_genesis_with_time(&header, 0, genesis_time)
            .expect("initialize test genesis");
    }
    storage
}

#[cfg(feature = "test-utils")]
fn branch_coinbase(tag: u32, height: u64) -> CoinbaseV1 {
    CoinbaseV1 {
        version: 1,
        height,
        subsidy: subsidy_atoms(height),
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value: subsidy_atoms(height),
            pk: [
                tag.wrapping_add(height as u32),
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                12,
            ],
            rho: [tag.wrapping_add(1), tag.wrapping_add(101), 3, 4],
            rcm: [tag.wrapping_add(201), tag.wrapping_add(301), 7, 8],
        }],
    }
}

/// Build a complete independent branch from the same genesis on its own
/// source Storage with `seal_next_block` (exact branch-specific ASERT targets).
#[cfg(feature = "test-utils")]
fn build_branch(
    storage: &mut Storage,
    tag: u32,
    count: u64,
    start_time: u64,
) -> Vec<(BlockBody, [u8; 64])> {
    let mut out = Vec::with_capacity(count as usize);
    let mut timestamp = start_time;
    for height in 1..=count {
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase: branch_coinbase(tag, height),
                transactions: Vec::new(),
            })
            .expect("seal branch block on independent source");
        let block_id = body.header.block_id();
        storage
            .connect_block(&body)
            .expect("connect branch block on independent source");
        out.push((body, block_id));
        timestamp = timestamp.checked_add(120).expect("timestamp overflow");
    }
    assert_eq!(storage.tip().expect("source tip").height, count);
    out
}

#[cfg(feature = "test-utils")]
fn expected_target(height: u64, parent_timestamp: u64, block1_timestamp: u64) -> [u8; 32] {
    asert_target(height, parent_timestamp, block1_timestamp).expect("exact ASERT target")
}

#[cfg(feature = "test-utils")]
#[test]
fn persisted_asert_metadata_follows_competing_branches_through_orphan_reorg_and_reopen() {
    let g = [0x86u8; 64];
    let temp_main = TempStorage::new("main");
    let temp_a = TempStorage::new("source-a");
    let temp_b = TempStorage::new("source-b");

    // Two complete valid branches from the same genesis. Different Block-1
    // timestamps => different ASERT block-1 anchors and targets at height>=2.
    let mut source_a = open_or_init_genesis(&temp_a.path, g);
    let a_blocks = build_branch(&mut source_a, 0xA100, 22, 1_900_000_000);
    let mut source_b = open_or_init_genesis(&temp_b.path, g);
    let b_blocks = build_branch(&mut source_b, 0xB100, 18, 1_900_050_000);
    assert_eq!(a_blocks.len(), 22);
    assert_eq!(b_blocks.len(), 18);
    assert_ne!(
        a_blocks[0].0.header.timestamp, b_blocks[0].0.header.timestamp,
        "the two branches must have distinct Block-1 ASERT anchors"
    );
    assert_eq!(
        source_a.next_target().expect("A source next target"),
        expected_target(
            23,
            a_blocks[21].0.header.timestamp,
            a_blocks[0].0.header.timestamp
        )
    );
    assert_eq!(
        source_b.next_target().expect("B source next target"),
        expected_target(
            19,
            b_blocks[17].0.header.timestamp,
            b_blocks[0].0.header.timestamp
        )
    );

    // Main storage starts on the A branch at height 6.
    let mut main = open_or_init_genesis(&temp_main.path, g);
    let genesis_id = main.genesis_header().expect("genesis header").block_id();
    for (body, _) in &a_blocks[..6] {
        main.connect_block(body).expect("connect initial A block");
    }
    assert_eq!(main.tip().expect("main tip").height, 6);
    assert_eq!(main.tip().unwrap().block_id, a_blocks[5].1);

    // Orphan store: B2..B17 are stored BEFORE their parent B1 exists. Their
    // per-header ASERT metadata cannot be derived at store time; only B1 is
    // stored after them. The canonical A6 tip must stay untouched.
    for (body, block_id) in b_blocks.iter().skip(1).take(16) {
        let stored = main
            .store_block(body)
            .expect("store B2..B17 orphan bodies before B1");
        assert_eq!(stored, *block_id);
    }
    assert_eq!(
        main.tip().unwrap().height,
        6,
        "storing orphan branch bodies must not move the canonical tip"
    );
    assert_eq!(main.tip().unwrap().block_id, a_blocks[5].1);
    let b1_stored = main
        .store_block(&b_blocks[0].0)
        .expect("store B1 after its descendants");
    assert_eq!(b1_stored, b_blocks[0].1);
    assert_eq!(main.tip().unwrap().height, 6);

    // Cascade/reorg onto B17 (17 blocks of work > A6). Every attached B block
    // (including B2..B17 whose metadata rows were absent at store time) must
    // get/derive the B branch metadata so target validation and later
    // next_target()/connect_block() use B's Block-1 timestamp.
    main.begin_reorg(genesis_id, b_blocks[16].1)
        .expect("begin reorg to orphan-cascaded B17");
    let outcome = main.resume_reorg().expect("resume reorg to B17");
    assert_eq!(outcome.from_tip, a_blocks[5].1);
    assert_eq!(outcome.target_tip, b_blocks[16].1);
    assert_eq!(outcome.common_ancestor, genesis_id);
    assert_eq!(outcome.attached, 17);
    assert_eq!(outcome.rolled_back, 6);
    assert_eq!(main.tip().unwrap().height, 17);
    assert_eq!(main.tip().unwrap().block_id, b_blocks[16].1);

    let b1_timestamp = b_blocks[0].0.header.timestamp;
    let expected_b18 = expected_target(
        18,
        b_blocks[16].0.header.timestamp,
        b1_timestamp,
    );
    assert_eq!(
        b_blocks[17].0.header.target, expected_b18,
        "source B18 target must be the exact B-branch ASERT target"
    );
    assert_eq!(
        main.next_target().expect("main next target after reorg to B17"),
        expected_b18,
        "next_target after orphan cascade/reorg must follow B's Block-1 ASERT anchor, not A's"
    );

    // Persistence across reopen: the canonical B branch and its ASERT anchor
    // survive storage close/reopen; a pre-built B18 child validates and connects.
    drop(main);
    let mut reopened = open_or_init_genesis(&temp_main.path, g);
    assert_eq!(reopened.tip().unwrap().height, 17);
    assert_eq!(reopened.tip().unwrap().block_id, b_blocks[16].1);
    assert_eq!(
        reopened.next_target().expect("next target after reopen on B17"),
        expected_b18,
        "persisted B-branch ASERT metadata must survive reopen"
    );
    reopened
        .connect_block(&b_blocks[17].0)
        .expect("connect B18 using persisted B-branch target");
    assert_eq!(reopened.tip().unwrap().height, 18);
    assert_eq!(reopened.tip().unwrap().block_id, b_blocks[17].1);

    // Competing branch A: store A7..A21 as a side branch on top of the already
    // stored A1..A6, then reorg back to A21 (21 work > B18 18 work). This
    // switches the active Block-1 anchor back to A and must revalidate all A
    // targets against A's metadata (not B's).
    for (body, block_id) in a_blocks.iter().skip(6).take(15) {
        let stored = reopened.store_block(body).expect("store A7..A21 side branch");
        assert_eq!(stored, *block_id);
    }
    assert_eq!(reopened.tip().unwrap().height, 18);
    assert_eq!(reopened.tip().unwrap().block_id, b_blocks[17].1);
    reopened
        .begin_reorg(genesis_id, a_blocks[20].1)
        .expect("begin reorg back to A21");
    let outcome = reopened.resume_reorg().expect("resume reorg back to A21");
    assert_eq!(outcome.from_tip, b_blocks[17].1);
    assert_eq!(outcome.target_tip, a_blocks[20].1);
    assert_eq!(outcome.common_ancestor, genesis_id);
    assert_eq!(outcome.attached, 21);
    assert_eq!(outcome.rolled_back, 18);
    assert_eq!(reopened.tip().unwrap().height, 21);
    assert_eq!(reopened.tip().unwrap().block_id, a_blocks[20].1);

    let a1_timestamp = a_blocks[0].0.header.timestamp;
    let expected_a22 = expected_target(
        22,
        a_blocks[20].0.header.timestamp,
        a1_timestamp,
    );
    assert_eq!(a_blocks[21].0.header.target, expected_a22);
    assert_eq!(
        reopened.next_target().expect("next target after reorg back to A21"),
        expected_a22,
        "next_target after switching back to A must follow A's Block-1 ASERT anchor"
    );

    // Reopen again while A is canonical: A metadata persists and a pre-built
    // A22 child with A's target connects successfully.
    drop(reopened);
    let mut final_store = open_or_init_genesis(&temp_main.path, g);
    assert_eq!(final_store.tip().unwrap().height, 21);
    assert_eq!(final_store.tip().unwrap().block_id, a_blocks[20].1);
    assert_eq!(
        final_store.next_target().expect("next target after final reopen"),
        expected_a22,
        "persisted A-branch ASERT metadata must survive reopen"
    );
    final_store
        .connect_block(&a_blocks[21].0)
        .expect("connect A22 using persisted A-branch target");
    assert_eq!(final_store.tip().unwrap().height, 22);
    assert_eq!(final_store.tip().unwrap().block_id, a_blocks[21].1);
    assert_eq!(
        final_store.next_target().expect("next target at A22"),
        expected_target(23, a_blocks[21].0.header.timestamp, a1_timestamp)
    );

    // The independent source of the non-canonical B branch is still intact;
    // its next target remains based on B's own anchor (sanity that the two
    // persisted candidates are genuinely branch-distinct).
    assert_eq!(
        source_b.next_target().expect("B source next target after main reorgs"),
        expected_target(19, b_blocks[17].0.header.timestamp, b1_timestamp)
    );
}

/// Default-feature compile/run surface (no `test-utils`): the production
/// strict constructors exist with the public signatures used by real nodes.
/// This does not mine or initialize blocks; it verifies the storage can be
/// opened/reopened in strict mode without the cfg-gated test-only APIs.
#[cfg(not(feature = "test-utils"))]
#[test]
fn default_strict_open_with_prune_surface_is_available_without_test_utils() {
    let g = [0x86u8; 64];
    let temp = TempStorage::new("strict-smoke");
    let storage = Storage::open_with_prune(&temp.path, g, None, PruneMode::Archive)
        .expect("default strict Storage::open_with_prune must be callable without test-utils");
    assert!(!storage.initialized().expect("initialized flag"));
    assert_eq!(storage.g(), g);
    assert_eq!(storage.prune_mode(), PruneMode::Archive);
    assert!(storage.next_target().is_err(), "uninitialized storage has no next target");
    drop(storage);
    let reopened = Storage::open(&temp.path, g, None)
        .expect("default strict Storage::open must reopen the empty database");
    assert!(!reopened.initialized().expect("initialized flag after reopen"));
    assert_eq!(reopened.prune_mode(), PruneMode::Archive);
}
