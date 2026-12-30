//! Pass B1 / HIGH-1 public-API regression: HeaderChain 16-header store window +
//! canonical retention + low-work side-fork spam, plus the documented Era-2
//! anchor scenario.
//!
//! Why `hydrate_trusted_headers`: the only public insertion paths are
//! `insert_headers` (real Argon2d PoW checked for every header; 64 headers at
//! MAX_TARGET would need ~64*4096 Argon2d hashes) and
//! `hydrate_trusted_headers` (the documented local-canonical-storage startup
//! path, which skips only PoW + wall-clock future-time checks). This file uses
//! the public trusted-hydration path so the test is fast and deterministic;
//! chain id, canonical encoding, height/parent continuity, exact ASERT target,
//! MTP, duplicate detection, cumulative-work fork choice and the bounded store
//! are all still validated by HeaderChain. No `#[cfg(test)]` helper is used.
//!
//! Era-2 two-branch scenario (documented; not run in the fast suite):
//! `gram_pow::ASERT_ERA2_ANCHOR_HEIGHT` is fixed at 1,051,200. For a header at
//! exactly height H=1,051,200, HeaderChain records
//! `era2_anchor = (parent_timestamp at H-1, target of header H)`; every child at
//! height >H derives its target with `asert_target_from_anchor(...,
//! ASERT_ERA2_ANCHOR_HEIGHT, anchor_time, anchor_target,
//! ASERT_HALFLIFE_ERA2_SECS)`. Distinct anchors therefore require two branches
//! whose height-(H-1) headers have different timestamps/targets (or H headers
//! with different targets). Exact public-API scenario:
//!   1. `HeaderChain::from_trusted_genesis(g, &genesis).unwrap()
//!       .with_max_headers(>= 1_051_200 + fork/pending nodes)` (the builder is
//!       public; there is no `set_max_headers` method on an existing chain).
//!   2. Hydrate canonical A headers from height 1 through H+2 using
//!       `hydrate_trusted_headers`, with A's Block-1 timestamp. At height H-1
//!       keep the header so a sibling B(H-1) can be built from A(H-2) with a
//!       different timestamp but the exact Era-1 ASERT target
//!       `asert_target(H-1, A(H-2).timestamp, A_block1_timestamp)`.
//!   3. Build B(H) from B(H-1): its target is the exhaustive Era-1 target
//!       `asert_target(H, B(H-1).timestamp, B_block1_timestamp)`; on insertion
//!       its recorded anchor is `(B(H-1).timestamp, B(H).target)`, distinct
//!       from A's `(A(H-1).timestamp, A(H).target)`.
//!   4. Build B(H+1) with
//!       `asert_target_from_anchor(H+1, B(H).timestamp, H,
//!       B(H-1).timestamp, &B(H).target, ASERT_HALFLIFE_ERA2_SECS)` and insert
//!       B(H-1), B(H), B(H+1) via `hydrate_trusted_headers`; canonical A must
//!       remain best by cumulative work, both branches' height-H anchors must
//!       be retained, and a B(H+2) child must validate against B's anchor while
//!       an A(H+3) child validates against A's distinct anchor.
//! This is not part of the fast window test: it needs >1,051,200 hydrated
//! headers and `max_headers` around 1,051,200 so every protected A ancestor
//! plus B's fork nodes fit; at the default 250,000 window an equal/lower-work
//! fork is correctly rejected `StoreFull` once the store is full. There is no
//! public API to lower/inject the fixed anchor height, so the full scenario is
//! intentionally documented rather than executed here.

use gram_net::{HeaderChain, HeaderChainError};
use gram_pow::{asert_target, tx_merkle_root, Header, MAX_TARGET};

const WINDOW: usize = 16;
const CANONICAL_HEADERS: u64 = 64;

fn genesis_header(g: [u8; 64]) -> Header {
    Header::new(
        g,
        0,
        [0u8; 64],
        1_700_000_000,
        MAX_TARGET,
        [0x22u8; 64],
        tx_merkle_root(&[]),
    )
}

/// Build the canonical chain's headers 1..=count with exact Era-1 ASERT
/// targets and strictly increasing timestamps (MTP-valid). PoW is not mined
/// because the public trusted-hydration path skips Argon2d for local headers.
fn canonical_headers(g: [u8; 64], genesis: &Header, count: u64) -> Vec<(Header, [u8; 316])> {
    let mut parent = genesis.clone();
    let mut timestamp = genesis.timestamp;
    let mut block1_timestamp = 0u64;
    let mut out = Vec::with_capacity(count as usize);
    for height in 1..=count {
        timestamp = timestamp.checked_add(120).expect("timestamp overflow");
        let target = if height == 1 {
            block1_timestamp = timestamp;
            MAX_TARGET
        } else {
            asert_target(height, parent.timestamp, block1_timestamp).expect("ASERT target")
        };
        let header = Header::new(
            g,
            height,
            parent.block_id(),
            timestamp,
            target,
            [0x5Au8; 64],
            tx_merkle_root(&[]),
        );
        let bytes = header.encode();
        out.push((header.clone(), bytes));
        parent = header;
    }
    out
}

#[test]
fn header_chain_window16_retains_canonical_64_and_rejects_low_work_fork_spam() {
    let g = [0x71u8; 64];
    let genesis = genesis_header(g);
    let genesis_id = genesis.block_id();
    let genesis_bytes = genesis.encode();

    let mut chain = HeaderChain::from_trusted_genesis(g, &genesis_bytes)
        .expect("trusted public genesis")
        .with_max_headers(WINDOW);
    assert_eq!(chain.best_height(), 0);
    assert_eq!(chain.len(), 1);

    let canonical = canonical_headers(g, &genesis, CANONICAL_HEADERS);
    let raw: Vec<[u8; 316]> = canonical.iter().map(|(_, bytes)| *bytes).collect();
    let validated = chain
        .hydrate_trusted_headers(&raw)
        .expect("64 valid canonical headers must fit the public 16-header store window");
    assert_eq!(validated.len(), CANONICAL_HEADERS as usize);
    assert_eq!(chain.best_height(), CANONICAL_HEADERS);
    assert_eq!(chain.best_tip().0, canonical[63].0.block_id());
    assert!(
        chain.len() <= WINDOW,
        "store must stay bounded by max_headers=16, got {}",
        chain.len()
    );
    assert_eq!(chain.len(), WINDOW, "the full window should be used");
    assert!(chain.contains(&genesis_id), "genesis must never be evicted");
    assert_eq!(chain.genesis_id(), genesis_id);
    assert_eq!(
        chain.active_path().first().copied(),
        Some(genesis_id),
        "active path starts at genesis"
    );
    assert_eq!(
        chain.active_path().last().copied(),
        Some(canonical[63].0.block_id()),
        "active path ends at canonical height 64"
    );
    assert!(chain.active_path().len() <= WINDOW);
    assert_eq!(chain.best_header_bytes(), Some(raw[63]));

    let locator = chain.locator();
    assert!(!locator.is_empty(), "locator must be non-empty");
    assert_eq!(
        locator.first().copied(),
        Some(canonical[63].0.block_id()),
        "locator starts at the best tip"
    );
    assert_eq!(
        locator.last().copied(),
        Some(genesis_id),
        "locator must walk back to retained genesis"
    );

    let tip_before = chain.best_tip();
    let path_before = chain.active_path().to_vec();
    let len_before = chain.len();
    let genesis_timestamp = genesis.timestamp;

    // Lower-work side-fork spam: each height-1 sibling forks from genesis with
    // a valid timestamp/target but only one block of work versus canonical 64.
    // Once the 16-entry window is full, all of these are rejected StoreFull and
    // must not perturb the canonical tip, path, count or genesis retention.
    let mut spam_ids = Vec::new();
    for round in 0..32u64 {
        let fork_time = genesis_timestamp + 1_000 + round * 120;
        let fork = Header::new(
            g,
            1,
            genesis_id,
            fork_time,
            MAX_TARGET,
            [0x77u8; 64],
            tx_merkle_root(&[]),
        );
        let fork_id = fork.block_id();
        spam_ids.push(fork_id);
        let error = chain
            .hydrate_trusted_headers(&[fork.encode()])
            .expect_err("a lower-work side fork must not be admitted into a full window");
        assert_eq!(error, HeaderChainError::StoreFull { max: WINDOW });
        assert!(!chain.contains(&fork_id));
        assert_eq!(chain.best_tip(), tip_before, "canonical tip changed by fork spam");
        assert_eq!(chain.best_height(), CANONICAL_HEADERS);
        assert_eq!(
            chain.active_path(),
            path_before.as_slice(),
            "canonical active path changed by fork spam"
        );
        assert_eq!(chain.len(), len_before, "store window count changed by fork spam");
        assert!(chain.contains(&genesis_id), "genesis lost during fork spam");
    }
    assert_eq!(spam_ids.len(), 32);
    assert!(spam_ids.iter().all(|id| !chain.contains(id)));

    // A two-header lower-work side branch (height 1 + height 2 with correct
    // exact target) is also rejected atomically: neither header is retained.
    let f1 = Header::new(
        g,
        1,
        genesis_id,
        genesis_timestamp + 99_000,
        MAX_TARGET,
        [0x78u8; 64],
        tx_merkle_root(&[]),
    );
    let f1_id = f1.block_id();
    let f2_target = asert_target(2, f1.timestamp, f1.timestamp).expect("height-2 target");
    let f2 = Header::new(
        g,
        2,
        f1_id,
        f1.timestamp + 120,
        f2_target,
        [0x78u8; 64],
        tx_merkle_root(&[]),
    );
    let f2_id = f2.block_id();
    let error = chain
        .hydrate_trusted_headers(&[f1.encode(), f2.encode()])
        .expect_err("a lower-work two-header side branch must be rejected when full");
    assert_eq!(error, HeaderChainError::StoreFull { max: WINDOW });
    assert!(!chain.contains(&f1_id));
    assert!(!chain.contains(&f2_id));
    assert_eq!(chain.best_tip(), tip_before);
    assert_eq!(chain.best_height(), CANONICAL_HEADERS);
    assert_eq!(chain.active_path(), path_before.as_slice());
    assert_eq!(chain.len(), len_before);
    assert!(chain.contains(&genesis_id));
    assert_eq!(chain.locator().last().copied(), Some(genesis_id));
}
