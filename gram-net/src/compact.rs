//! BIP152-style compact-block reconciliation with bounded pending state.
//!
//! The announcement carries the canonical header, full public coinbase, a
//! per-announcement nonce and one 8-byte SipHash short ID per regular
//! transaction. Known mempool accepted/orphan/cache txids are matched through
//! the injected [`TxLookup`]. Missing transactions are requested by their
//! block-order index (coinbase is index 0, never requested). Ambiguous
//! (collision), unavailable, malformed, mismatched or Strict-invalid results
//! never guess: they return a full-block fallback decision.

use std::collections::{HashMap, VecDeque};

use crate::block::{
    decode_block_v1, encode_block_v1, txid_from_record, BlockParts, CompactBlock, ShortIdHasher,
    StrictBlockValidator,
};
use crate::peer::PruneMode;
use crate::{BlockAcceptance,Hash, NetError, MAX_GETBLOCKTXN_INDICES, MAX_REGULAR_TXS};

pub const MAX_PENDING_COMPACT: usize = 16;

/// Mempool accepted + orphan + cache view injected by the node. Returned
/// transaction records are canonical regular records without outer length.
pub trait TxLookup: Send + Sync {
    /// All known txids (accepted, orphan and cache). Must be bounded by host.
    fn known_txids(&self) -> Vec<Hash>;
    fn transaction_by_id(&self, txid: &Hash) -> Option<Vec<u8>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactFallback {
    Collision { short_id: u64 },
    DuplicateShortId(u64),
    Malformed(String),
    TransactionUnavailable(Hash),
    StrictValidationFailed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactDecision {
    Reassembled { block_id: Hash, block: Vec<u8>, acceptance: BlockAcceptance },
    NeedTransactions { block_id: Hash, indices: Vec<u16> },
    FallbackGetBlock { block_id: Hash, reason: CompactFallback },
    Ignored { block_id: Hash },
}

struct PendingCompact {
    block_id: Hash,
    compact: CompactBlock,
    matched: Vec<Option<Hash>>,
    provided: HashMap<u16, Vec<u8>>,
    requested: Vec<u16>,
    attempts: u8,
}

pub struct CompactBlockManager {
    pending: HashMap<Hash, PendingCompact>,
    order: VecDeque<Hash>,
    max_pending: usize,
}

impl Default for CompactBlockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CompactBlockManager {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
            order: VecDeque::new(),
            max_pending: MAX_PENDING_COMPACT,
        }
    }

    pub fn with_max_pending(max_pending: usize) -> Self {
        Self {
            pending: HashMap::new(),
            order: VecDeque::new(),
            max_pending: max_pending.max(1),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn forget(&mut self, block_id: &Hash) {
        self.pending.remove(block_id);
        if let Some(pos) = self.order.iter().position(|id| id == block_id) {
            self.order.remove(pos);
        }
    }

    fn remember(&mut self, state: PendingCompact) {
        let block_id = state.block_id;
        if self.pending.contains_key(&block_id) {
            self.forget(&block_id);
        }
        while self.order.len() >= self.max_pending {
            if let Some(oldest) = self.order.pop_front() {
                self.pending.remove(&oldest);
            }
        }
        self.order.push_back(block_id);
        self.pending.insert(block_id, state);
    }

    fn resolve(
        compact: &CompactBlock,
        block_id: &Hash,
        lookup: &dyn TxLookup,
        hasher: &dyn ShortIdHasher,
    ) -> Result<(Vec<Option<Hash>>, Vec<u16>), CompactFallback> {
        let mut known = lookup.known_txids();
        known.sort_unstable();
        known.dedup();
        let mut candidates: HashMap<u64, Vec<Hash>> = HashMap::new();
        for txid in known {
            let short = hasher.short_id(block_id, compact.nonce, &txid);
            candidates.entry(short).or_default().push(txid);
        }
        let mut matched = Vec::with_capacity(compact.short_ids.len());
        let mut missing = Vec::new();
        for (position, short) in compact.short_ids.iter().enumerate() {
            match candidates.get(short) {
                None => {
                    matched.push(None);
                    let block_index = u16::try_from(position + 1)
                        .map_err(|_| CompactFallback::Malformed("tx index overflow".into()))?;
                    missing.push(block_index);
                }
                Some(found) if found.len() == 1 => matched.push(Some(found[0])),
                Some(found) => {
                    // BIP152 collision: never pick one candidate heuristically.
                    let _ = found;
                    return Err(CompactFallback::Collision { short_id: *short });
                }
            }
        }
        if missing.len() > MAX_GETBLOCKTXN_INDICES {
            return Err(CompactFallback::Malformed(format!(
                "missing index list {} exceeds cap",
                missing.len()
            )));
        }
        Ok((matched, missing))
    }

    fn assemble(
        compact: &CompactBlock,
        block_id: Hash,
        matched: &[Option<Hash>],
        provided: &HashMap<u16, Vec<u8>>,
        lookup: &dyn TxLookup,
        validator: &dyn StrictBlockValidator,
    ) -> Result<(Vec<u8>, BlockAcceptance), CompactFallback> {
        if compact.short_ids.len() > MAX_REGULAR_TXS {
            return Err(CompactFallback::Malformed(
                "compact block has too many short IDs".into(),
            ));
        }
        let mut transactions = Vec::with_capacity(compact.short_ids.len());
        for (position, matched_txid) in matched.iter().enumerate() {
            let block_index = u16::try_from(position + 1)
                .map_err(|_| CompactFallback::Malformed("tx index overflow".into()))?;
            let record = if let Some(record) = provided.get(&block_index) {
                record.clone()
            } else if let Some(txid) = matched_txid {
                lookup.transaction_by_id(txid).ok_or_else(|| {
                    CompactFallback::TransactionUnavailable(*txid)
                })?
            } else {
                return Err(CompactFallback::Malformed(
                    "missing transaction was not supplied".into(),
                ));
            };
            let actual = txid_from_record(&record)
                .map_err(|error| CompactFallback::Malformed(format!("tx record: {error}")))?;
            if let Some(expected) = matched_txid {
                if &actual != expected {
                    return Err(CompactFallback::Malformed(
                        "mempool transaction no longer matches selected txid".into(),
                    ));
                }
            }
            transactions.push(record);
        }
        let parts = BlockParts {
            header: compact.header,
            block_id,
            coinbase: Some(compact.coinbase.clone()),
            transactions,
            txids: Vec::new(),
        };
        let block = encode_block_v1(&parts)
            .map_err(|error| CompactFallback::Malformed(format!("reassembly: {error}")))?;
        // The host must run its full ValidationMode::Strict / state / proof
        // transition here, not merely our structural decode.
        let acceptance = validator
            .validate_strict(&block)
            .map_err(CompactFallback::StrictValidationFailed)?;
        Ok((block, acceptance))
    }

    /// Process a compact announcement. `hasher` is the production
    /// [`crate::SipHash24ShortId`] in normal operation; tests inject a
    /// collision-prone hasher to exercise the collision fallback.
    pub fn on_compact_block(
        &mut self,
        compact: CompactBlock,
        lookup: &dyn TxLookup,
        validator: &dyn StrictBlockValidator,
        hasher: &dyn ShortIdHasher,
    ) -> Result<CompactDecision, NetError> {
        let block_id = compblock_id(&compact)?;
        if let Err(error) = compact.validate_shape() {
            return Ok(CompactDecision::FallbackGetBlock {
                block_id,
                reason: CompactFallback::Malformed(error.to_string()),
            });
        }
        let (matched, missing) = match Self::resolve(&compact, &block_id, lookup, hasher) {
            Ok(value) => value,
            Err(reason) => {
                return Ok(CompactDecision::FallbackGetBlock { block_id, reason });
            }
        };
        if missing.is_empty() {
            return match Self::assemble(&compact, block_id, &matched, &HashMap::new(), lookup, validator) {
                Ok((block, acceptance)) => Ok(CompactDecision::Reassembled { block_id, block, acceptance }),
                Err(reason) => Ok(CompactDecision::FallbackGetBlock { block_id, reason }),
            };
        }
        let requested = missing.clone();
        self.remember(PendingCompact {
            block_id,
            compact,
            matched,
            provided: HashMap::new(),
            requested: requested.clone(),
            attempts: 1,
        });
        Ok(CompactDecision::NeedTransactions {
            block_id,
            indices: requested,
        })
    }

    /// Process a bounded BlockTxn answer. Only requested indices are accepted;
    /// duplicate/unsolicited/short-id-mismatched records fall back to GetBlock.
    pub fn on_block_txn(
        &mut self,
        block_id: Hash,
        transactions: Vec<Vec<u8>>,
        lookup: &dyn TxLookup,
        validator: &dyn StrictBlockValidator,
        hasher: &dyn ShortIdHasher,
    ) -> Result<CompactDecision, NetError> {
        let Some(mut state) = self.pending.remove(&block_id) else {
            return Ok(CompactDecision::Ignored { block_id });
        };
        if let Some(pos) = self.order.iter().position(|id| id == &block_id) {
            self.order.remove(pos);
        }
        if transactions.len() != state.requested.len() || transactions.len() > MAX_GETBLOCKTXN_INDICES {
            let reason = CompactFallback::Malformed(
                "blocktxn response count does not match requested indices".into(),
            );
            return Ok(CompactDecision::FallbackGetBlock { block_id, reason });
        }
        for (position, tx) in transactions.into_iter().enumerate() {
            let index = state.requested[position];
            if index == 0 || index as usize > state.compact.short_ids.len() {
                return Ok(CompactDecision::FallbackGetBlock {
                    block_id,
                    reason: CompactFallback::Malformed(
                        "blocktxn index outside regular transaction range".into(),
                    ),
                });
            }
            let actual = match txid_from_record(&tx) {
                Ok(value) => value,
                Err(error) => {
                    return Ok(CompactDecision::FallbackGetBlock {
                        block_id,
                        reason: CompactFallback::Malformed(format!("blocktxn tx: {error}")),
                    })
                }
            };
            let expected_short = state.compact.short_ids[index as usize - 1];
            if hasher.short_id(&block_id, state.compact.nonce, &actual) != expected_short {
                return Ok(CompactDecision::FallbackGetBlock {
                    block_id,
                    reason: CompactFallback::Malformed(
                        "blocktxn transaction short ID does not match".into(),
                    ),
                });
            }
            state.provided.insert(index, tx);
        }
        // Every requested index must now be present; otherwise fall back rather
        // than loop forever on a lying peer.
        if state.requested.iter().any(|index| !state.provided.contains_key(index)) {
            return Ok(CompactDecision::FallbackGetBlock {
                block_id,
                reason: CompactFallback::Malformed("incomplete blocktxn response".into()),
            });
        }
        state.attempts = state.attempts.saturating_add(1);
        match Self::assemble(
            &state.compact,
            block_id,
            &state.matched,
            &state.provided,
            lookup,
            validator,
        ) {
            Ok((block, acceptance)) => Ok(CompactDecision::Reassembled { block_id, block, acceptance }),
            Err(reason) => Ok(CompactDecision::FallbackGetBlock { block_id, reason }),
        }
    }

    /// Choose how to answer `getstrippedblock`-style requests without leaking a
    /// full block under a proofs-only pruning policy.
    pub fn serve_block_for_mode(mode: PruneMode, block: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if mode == PruneMode::Proofs {
            None
        } else {
            block
        }
    }
}

fn compblock_id(compact: &CompactBlock) -> Result<Hash, NetError> {
    compact.block_id().map_err(|error| NetError::Compact(error.to_string()))
}

// Compile-time guard: compact reconciliation never accepts more short IDs than
// the canonical block has regular transaction slots.
const _: () = assert!(MAX_REGULAR_TXS <= crate::MAX_SHORT_IDS);

#[allow(dead_code)]
fn _structural_bound(block: &[u8]) -> Result<(), NetError> {
    decode_block_v1(block).map(|_| ())
}
