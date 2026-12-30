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

use gram_net::chain::HeadersForResult;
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

/// A single incoming header fits the 16-entry window (batch <= max_headers-1).
/// Hydrate the 64-header canonical chain one header at a time, as a real IBD
/// peer delivers it; a single 64-header batch is intentionally too large for a
/// 16-entry window and must be rejected StoreFull.
fn hydrate_windowed_chain(chain: &mut HeaderChain, raw: &[[u8; 316]]) -> usize {
    let mut inserted = 0usize;
    for bytes in raw {
        inserted += chain
            .hydrate_trusted_headers(std::slice::from_ref(bytes))
            .expect("single canonical header fits the window")
            .len();
    }
    inserted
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
    let validated = hydrate_windowed_chain(&mut chain, &raw);
    assert_eq!(validated, CANONICAL_HEADERS as usize);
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

fn next_header_with_state(
    g: [u8; 64],
    parent: &Header,
    height: u64,
    target: [u8; 32],
    timestamp: u64,
    state_tag: u8,
) -> Header {
    Header::new(
        g,
        height,
        parent.block_id(),
        timestamp,
        target,
        [state_tag; 64],
        tx_merkle_root(&[]),
    )
}

#[test]
fn full_windowed_reorg_and_multi_header_ibd_after_stale_side_fork_do_not_store_full() {
    let g = [0x72u8; 64];
    let genesis = genesis_header(g);
    let genesis_id = genesis.block_id();
    let genesis_bytes = genesis.encode();
    let canonical = canonical_headers(g, &genesis, CANONICAL_HEADERS);
    let raw: Vec<[u8; 316]> = canonical.iter().map(|(_, bytes)| *bytes).collect();
    let block1_time = canonical[0].0.timestamp;

    // (a) Routine 1-block-deep heavier reorg [S_64, S_65] off B_63 on a full
    // 16-entry window (canonical height 64). This must succeed cleanly.
    let mut chain = HeaderChain::from_trusted_genesis(g, &genesis_bytes)
        .expect("trusted genesis")
        .with_max_headers(WINDOW);
    assert_eq!(hydrate_windowed_chain(&mut chain, &raw), 64);
    let b63 = &canonical[62].0;
    let s64_time = b63.timestamp + 121;
    let s64 = next_header_with_state(
        g,
        b63,
        64,
        asert_target(64, b63.timestamp, block1_time).expect("S64 target"),
        s64_time,
        0x91,
    );
    let s65_time = s64.timestamp + 120;
    let s65 = next_header_with_state(
        g,
        &s64,
        65,
        asert_target(65, s64.timestamp, block1_time).expect("S65 target"),
        s65_time,
        0x92,
    );
    let s65_id = s65.block_id();
    let validated = chain
        .hydrate_trusted_headers(&[s64.encode(), s65.encode()])
        .expect("heavier routine reorg must be admitted on a full window");
    assert_eq!(validated.len(), 2);
    assert_eq!(chain.best_height(), 65);
    assert_eq!(chain.best_tip().0, s65_id);
    assert_eq!(chain.len(), WINDOW, "window stays bounded");
    assert!(chain.contains(&genesis_id), "genesis retained");
    assert!(chain.contains(&b63.block_id()), "fork point retained");
    assert!(chain.active_path().last().copied() == Some(s65_id));

    // (b) A single stale side-fork header inside a canonical batch must not
    // wedge subsequent multi-header canonical IBD batches.
    let mut chain2 = HeaderChain::from_trusted_genesis(g, &genesis_bytes)
        .expect("trusted genesis")
        .with_max_headers(WINDOW);
    assert_eq!(hydrate_windowed_chain(&mut chain2, &raw), 64);
    let b64 = &canonical[63].0;
    let b65 = next_header_with_state(
        g,
        b64,
        65,
        asert_target(65, b64.timestamp, block1_time).expect("B65 target"),
        b64.timestamp + 120,
        0x31,
    );
    let b66 = next_header_with_state(
        g,
        &b65,
        66,
        asert_target(66, b65.timestamp, block1_time).expect("B66 target"),
        b65.timestamp + 120,
        0x32,
    );
    let stale_s65 = next_header_with_state(
        g,
        b64,
        65,
        asert_target(65, b64.timestamp, block1_time).expect("S65 target"),
        b64.timestamp + 125,
        0x77,
    );
    let stale_s65_id = stale_s65.block_id();
    chain2
        .hydrate_trusted_headers(&[b65.encode(), b66.encode(), stale_s65.encode()])
        .expect("canonical branch wins despite one stale side header");
    assert_eq!(chain2.best_height(), 66);
    assert_eq!(chain2.len(), WINDOW);
    assert!(
        chain2.contains(&stale_s65_id),
        "the stale side-fork header is retained inside the full window after batch admission"
    );
    let b67 = next_header_with_state(
        g,
        &b66,
        67,
        asert_target(67, b66.timestamp, block1_time).expect("B67 target"),
        b66.timestamp + 120,
        0x33,
    );
    let b68 = next_header_with_state(
        g,
        &b67,
        68,
        asert_target(68, b67.timestamp, block1_time).expect("B68 target"),
        b67.timestamp + 120,
        0x34,
    );
    let b68_id = b68.block_id();
    chain2
        .hydrate_trusted_headers(&[b67.encode(), b68.encode()])
        .expect("multi-header canonical IBD must continue after a stale side fork");
    assert_eq!(chain2.best_height(), 68);
    assert_eq!(chain2.best_tip().0, b68_id);
    assert_eq!(chain2.len(), WINDOW);
    assert!(
        !chain2.contains(&stale_s65_id),
        "the stale side leaf must be reclaimed before canonical-successor IBD continues"
    );

    // (c) Low-work side-fork spam on the full window still returns StoreFull
    // and never evicts a canonical header.
    let before_path = chain2.active_path().to_vec();
    let before_tip = chain2.best_tip();
    let low = next_header_with_state(
        g,
        &genesis,
        1,
        MAX_TARGET,
        genesis.timestamp + 50_000,
        0xee,
    );
    let low_id = low.block_id();
    let error = chain2
        .hydrate_trusted_headers(&[low.encode()])
        .expect_err("low-work side-fork spam must be rejected");
    assert_eq!(error, HeaderChainError::StoreFull { max: WINDOW });
    assert!(!chain2.contains(&low_id));
    assert_eq!(chain2.best_tip(), before_tip);
    assert_eq!(chain2.active_path(), before_path.as_slice());
    assert_eq!(chain2.len(), WINDOW);
}

#[test]
fn windowed_headers_for_never_serves_disconnected_post_window_headers() {
    let g = [0x73u8; 64];
    let genesis = genesis_header(g);
    let genesis_id = genesis.block_id();
    let genesis_bytes = genesis.encode();
    let canonical = canonical_headers(g, &genesis, CANONICAL_HEADERS);
    let raw: Vec<[u8; 316]> = canonical.iter().map(|(_, bytes)| *bytes).collect();
    let mut chain = HeaderChain::from_trusted_genesis(g, &genesis_bytes)
        .expect("trusted genesis")
        .with_max_headers(WINDOW);
    assert_eq!(hydrate_windowed_chain(&mut chain, &raw), 64);
    assert_eq!(chain.best_height(), CANONICAL_HEADERS);
    assert_eq!(chain.len(), WINDOW);

    // B_1..B_49 have been evicted. A genesis locator must NOT be answered with
    // disconnected B_50.. headers; the checked API reports host fallback.
    let checked = chain.headers_for_checked(&[genesis_id], &[0u8; 64], 2000);
    assert_eq!(checked, HeadersForResult::FallbackToHost);
    let compat = chain.headers_for(&[genesis_id], &[0u8; 64], 2000);
    assert!(
        compat.is_empty(),
        "compat headers_for must never return disconnected headers, got {} headers",
        compat.len()
    );
    // A locator inside the in-memory suffix still serves contiguous children.
    let in_window = canonical[55].0.block_id(); // B_56 remains in the 16-entry window
    let checked = chain.headers_for_checked(&[in_window], &[0u8; 64], 2000);
    match checked {
        HeadersForResult::Headers(headers) => {
            assert_eq!(headers.len(), (CANONICAL_HEADERS - 56) as usize);
            let first = Header::decode(&headers[0]).expect("decode first served header");
            assert_eq!(first.parent_block_id, in_window);
            assert_eq!(first.height, 57);
        }
        other => panic!("expected in-window contiguous headers, got {other:?}"),
    }
}

#[test]
fn mtp_history_survives_window_eviction_for_deep_heavier_forks() {
    let g = [0x74u8; 64];
    let genesis = genesis_header(g);
    let genesis_id = genesis.block_id();
    let genesis_bytes = genesis.encode();
    let canonical = canonical_headers(g, &genesis, CANONICAL_HEADERS);
    let raw: Vec<[u8; 316]> = canonical.iter().map(|(_, bytes)| *bytes).collect();
    let block1_time = canonical[0].0.timestamp;

    let mut chain = HeaderChain::from_trusted_genesis(g, &genesis_bytes)
        .expect("trusted genesis")
        .with_max_headers(WINDOW);
    assert_eq!(hydrate_windowed_chain(&mut chain, &raw), 64);
    assert_eq!(chain.len(), WINDOW);

    // The window retains genesis + B_50..=B_64. B_55's true 11-header MTP is
    // B_50's timestamp; B_45..=B_49 have been evicted from the node store.
    let b50 = &canonical[49].0;
    let b55 = &canonical[54].0;
    assert!(chain.contains(&b55.block_id()));
    let stale_target = asert_target(56, b55.timestamp, block1_time).expect("S56 target");
    let at_true_mtp = next_header_with_state(
        g,
        b55,
        56,
        stale_target,
        b50.timestamp,
        0x8f,
    );
    assert_eq!(
        chain
            .hydrate_trusted_headers(&[at_true_mtp.encode()])
            .expect_err("timestamp equal to the true MTP must be rejected"),
        HeaderChainError::TimestampNotAboveMtp
    );

    // Build a heavier 10-header fork off retained B_55. S_56 is only one second
    // above the true MTP (B_50) and far below the shortened-history upper
    // median (B_53) that the pre-fix walk would have used. Every following
    // timestamp is +120s and remains above the true carried-history MTP.
    let mut parent = b55.clone();
    let mut timestamp = b50.timestamp + 1;
    let mut fork = Vec::new();
    for height in 56..=65u64 {
        let target = asert_target(height, parent.timestamp, block1_time)
            .expect("fork ASERT target");
        let header = next_header_with_state(
            g,
            &parent,
            height,
            target,
            timestamp,
            0xa0 + (height - 56) as u8,
        );
        fork.push(header.encode());
        parent = header;
        timestamp += 120;
    }
    let validated = chain
        .hydrate_trusted_headers(&fork)
        .expect("a valid deep fork must not inherit a stricter truncated MTP");
    assert_eq!(validated.len(), 10);
    assert_eq!(chain.best_height(), 65);
    assert_eq!(chain.best_tip().0, parent.block_id());
    assert!(chain.contains(&b55.block_id()), "fork point stays retained");
    assert!(chain.contains(&genesis_id));
    assert_eq!(chain.len(), WINDOW);
}
