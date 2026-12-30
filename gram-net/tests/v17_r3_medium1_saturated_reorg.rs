//! R3-MEDIUM-1 regression: a saturated P2pNode header window must advance
//! through a local reorg using the captured initial locator, without falling
//! back to the host's full canonical-header list.
//!
//! The test builds 250,001 headers after genesis (all at MAX_TARGET with
//! +120s timestamps, so every exact ASERT target is MAX_TARGET).  A local
//! reorg then replaces A250000..A250001 with B250000..B250002 forking at
//! A249999.  The host streams a bounded suffix after the first matching
//! locator; after the reorg it skips the already-shared prefix and returns
//! only the three new headers.
//!
//! Public gram-net APIs only.  Run in release: building and hydrating 250k
//! headers is intentionally outside the fast debug path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use gram_net::{
    BlockAcceptance, Hash, HeaderBytes, NetHost, P2pConfig, P2pNode, SystemClock,
};
use gram_pow::{tx_merkle_root, Header, MAX_TARGET};

const GENESIS_TIME: u64 = 1_700_000_000;
const A_TIP_HEIGHT: u64 = 250_001;
const FORK_HEIGHT: usize = 249_999;
const B_TIP_HEIGHT: u64 = 250_002;

struct HostState {
    canonical: Vec<HeaderBytes>,
    index: HashMap<Hash, usize>,
    tip: Hash,
    /// First canonical index not already known to be in the node's old window.
    /// For A this is 1 (skip genesis); after the local reorg this is 250000
    /// (skip the shared genesis..A249999 prefix).
    resume_index: usize,
}

struct TestHost {
    state: Mutex<HostState>,
    full_canonical_calls: AtomicUsize,
}

impl TestHost {
    fn new() -> Self {
        Self {
            state: Mutex::new(HostState {
                canonical: Vec::new(),
                index: HashMap::new(),
                tip: [0u8; 64],
                resume_index: 0,
            }),
            full_canonical_calls: AtomicUsize::new(0),
        }
    }

    fn install(
        &self,
        canonical: Vec<HeaderBytes>,
        ids: Vec<Hash>,
        tip: Hash,
        resume_index: usize,
    ) {
        let index = ids
            .into_iter()
            .enumerate()
            .map(|(position, id)| (id, position))
            .collect();
        *self.state.lock().unwrap() = HostState {
            canonical,
            index,
            tip,
            resume_index,
        };
    }

    fn full_canonical_calls(&self) -> usize {
        self.full_canonical_calls.load(Ordering::SeqCst)
    }
}

impl NetHost for TestHost {
    fn accept_header(&self, _id: &Hash, _header: &HeaderBytes) -> Result<(), String> {
        Ok(())
    }

    fn accept_block(&self, _block: &[u8]) -> Result<BlockAcceptance, String> {
        Err("block acceptance is not used by this header-only host".into())
    }

    fn block_by_id(&self, _id: &Hash) -> Option<Vec<u8>> {
        None
    }

    fn known_txids(&self) -> Vec<Hash> {
        Vec::new()
    }

    fn transaction_by_id(&self, _txid: &Hash) -> Option<Vec<u8>> {
        None
    }

    fn accept_transaction(&self, _txid: &Hash, _transaction: &[u8]) -> Result<(), String> {
        Err("transaction acceptance is not used by this header-only host".into())
    }

    fn active_tip(&self) -> Option<Hash> {
        Some(self.state.lock().unwrap().tip)
    }

    fn canonical_headers(&self) -> Vec<HeaderBytes> {
        self.full_canonical_calls.fetch_add(1, Ordering::SeqCst);
        self.state.lock().unwrap().canonical.clone()
    }

    fn canonical_headers_after_locator(
        &self,
        locator: &[Hash],
        limit: usize,
    ) -> Vec<HeaderBytes> {
        if limit == 0 {
            return Vec::new();
        }
        let state = self.state.lock().unwrap();
        let Some(matched) = locator
            .iter()
            .find_map(|id| state.index.get(id).copied())
        else {
            return Vec::new();
        };
        // After a reorg, headers between the matched shared locator entry and
        // the fork point are already in the node's old window.  The host's
        // bounded stream starts at the first new suffix header.
        let start = (matched + 1).max(state.resume_index);
        if start >= state.canonical.len() {
            return Vec::new();
        }
        let end = start.saturating_add(limit).min(state.canonical.len());
        state.canonical[start..end].to_vec()
    }

    fn header_by_id(&self, id: &Hash) -> Option<HeaderBytes> {
        let state = self.state.lock().unwrap();
        state
            .index
            .get(id)
            .and_then(|position| state.canonical.get(*position))
            .copied()
    }
}

fn build_a_chain(g: Hash) -> (Header, Vec<HeaderBytes>, Vec<Hash>, HeaderBytes) {
    let empty_root = tx_merkle_root(&[]);
    let genesis = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        [0x22u8; 64],
        empty_root,
    );
    let genesis_id = genesis.block_id();
    let mut headers = Vec::with_capacity(A_TIP_HEIGHT as usize + 2);
    let mut ids = Vec::with_capacity(A_TIP_HEIGHT as usize + 2);
    headers.push(genesis.encode());
    ids.push(genesis_id);
    let mut parent_id = genesis_id;
    for height in 1..=A_TIP_HEIGHT {
        let header = Header::new(
            g,
            height,
            parent_id,
            GENESIS_TIME + height * 120,
            MAX_TARGET,
            [0x33u8; 64],
            empty_root,
        );
        let id = header.block_id();
        headers.push(header.encode());
        ids.push(id);
        parent_id = id;
    }
    let genesis_bytes = genesis.encode();
    (genesis, headers, ids, genesis_bytes)
}

fn build_b_branch(
    g: Hash,
    a_headers: &[HeaderBytes],
    a_ids: &[Hash],
) -> (Vec<HeaderBytes>, Vec<Hash>) {
    let empty_root = tx_merkle_root(&[]);
    // Shared prefix is genesis..A249999 (indices 0..=249999).
    let shared_count = FORK_HEIGHT + 1;
    let mut headers = a_headers[..shared_count].to_vec();
    let mut ids = a_ids[..shared_count].to_vec();
    let mut parent_id = ids[FORK_HEIGHT];
    for height in (FORK_HEIGHT as u64 + 1)..=B_TIP_HEIGHT {
        let header = Header::new(
            g,
            height,
            parent_id,
            GENESIS_TIME + height * 120,
            MAX_TARGET,
            [0x44u8; 64],
            empty_root,
        );
        let id = header.block_id();
        headers.push(header.encode());
        ids.push(id);
        parent_id = id;
    }
    (headers, ids)
}

#[test]
fn saturated_window_reorg_hydrates_from_initial_locator_without_full_scan() {
    let g = [0x71u8; 64];
    let (_genesis, a_headers, a_ids, genesis_bytes) = build_a_chain(g);
    let (b_headers, b_ids) = build_b_branch(g, &a_headers, &a_ids);
    let a_tip_id = *a_ids.last().expect("A tip");
    let b_tip_id = *b_ids.last().expect("B tip");
    assert_eq!(a_ids.len(), A_TIP_HEIGHT as usize + 1);

    let host = Arc::new(TestHost::new());
    host.install(a_headers, a_ids, a_tip_id, 1);
    let dynamic_host: Arc<dyn NetHost> = host.clone();
    let config = P2pConfig::new(g, genesis_bytes);
    let clock: Arc<dyn gram_net::Clock> = Arc::new(SystemClock);
    let handle =
        P2pNode::start(config, clock, dynamic_host).expect("startup hydrates saturated A window");
    assert_eq!(handle.best_header_tip(), Some((a_tip_id, A_TIP_HEIGHT)));
    assert_eq!(
        host.full_canonical_calls(),
        0,
        "startup must stream through canonical_headers_after_locator"
    );

    // Local reorg: A250000..A250001 are orphaned; the heavier B branch forks
    // at A249999 and adds B250000..B250002 (three new headers).
    host.install(b_headers, b_ids, b_tip_id, FORK_HEIGHT + 1);
    let inserted = handle
        .hydrate_from_host()
        .expect("reorg hydration must fit the saturated 250k window");
    assert_eq!(inserted, 3);
    assert_eq!(handle.best_header_tip(), Some((b_tip_id, B_TIP_HEIGHT)));
    assert_eq!(
        host.full_canonical_calls(),
        0,
        "reorg hydration must use initial_locator, not canonical_headers()"
    );
    handle.stop();
}
