//! Self-contained Phase V1-5 integration checks that do not require a running
//! node: compact-block normal/collision/malformed fallback with a synthetic
//! canonical pool_v1 block. (Harness/peer/Dandelion tests live in the modules.)

use std::collections::HashMap;

use gram_net::{
    compact_block_for, decode_block_v1, BlockAcceptance, encode_block_v1, txid_from_record, BlockParts,
    CompactBlock, CompactBlockManager, CompactDecision, CompactFallback, Hash, HighSipHasher,
    ShortIdHasher, SipHash24ShortId, StrictBlockValidator, TxLookup,
};
use gram_pow::{
    tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET,
};

struct MapLookup {
    known: Vec<Hash>,
    txs: HashMap<Hash, Vec<u8>>,
}

impl TxLookup for MapLookup {
    fn known_txids(&self) -> Vec<Hash> {
        self.known.clone()
    }

    fn transaction_by_id(&self, txid: &Hash) -> Option<Vec<u8>> {
        self.txs.get(txid).cloned()
    }
}

struct StrictOk;
impl StrictBlockValidator for StrictOk {
    fn validate_strict(&self, block: &[u8]) -> Result<BlockAcceptance, String> {
        decode_block_v1(block).map(|_| BlockAcceptance::Accepted).map_err(|error| error.to_string())
    }
}

struct StrictReject;
impl StrictBlockValidator for StrictReject {
    fn validate_strict(&self, _block: &[u8]) -> Result<BlockAcceptance, String> {
        Err("test STARK/state rejection".into())
    }
}

fn record(tag: u8, proof_len: usize) -> Vec<u8> {
    let mut record = vec![0u8; 345 + 2 * 1852];
    record[0] = tag;
    record[345] = 1; // Normal ciphertext layout
    record[345 + 1852] = 1;
    record.push(0); // no exit openings
    record.extend_from_slice(&(proof_len as u32).to_le_bytes());
    record.extend(std::iter::repeat(0x55u8).take(proof_len));
    record
}

fn coinbase_bytes(height: u64) -> Vec<u8> {
    let coinbase = CoinbaseV1 {
        version: 1,
        height,
        subsidy: 5_000_000_000,
        fees_total: 0,
        outputs: vec![
            CoinbaseOutputV1 {
                value: 1,
                pk: [1; 12],
                rho: [2; 4],
                rcm: [3; 4],
            },
            CoinbaseOutputV1 {
                value: 2,
                pk: [4; 12],
                rho: [5; 4],
                rcm: [6; 4],
            },
        ],
    };
    coinbase.encode().unwrap()
}

fn build_block(records: Vec<Vec<u8>>) -> (Vec<u8>, Vec<Hash>) {
    let g = [0x42u8; 64];
    let cb = coinbase_bytes(1);
    let decoded_cb = CoinbaseV1::decode(&cb).unwrap();
    let mut ids = vec![decoded_cb.coinbase_id().unwrap()];
    let mut regular = Vec::new();
    for record in &records {
        let id = txid_from_record(record).unwrap();
        ids.push(id);
        regular.push(id);
    }
    let header = Header::new(
        g,
        1,
        [0u8; 64],
        1_700_000_000,
        MAX_TARGET,
        [4u8; 64],
        tx_merkle_root(&ids),
    );
    let parts = BlockParts {
        header: header.encode(),
        block_id: header.block_id(),
        coinbase: Some(cb),
        transactions: records,
        txids: Vec::new(),
    };
    (encode_block_v1(&parts).unwrap(), regular)
}

fn lookup(records: &[Vec<u8>]) -> MapLookup {
    let mut txs = HashMap::new();
    let mut known = Vec::new();
    for record in records {
        let txid = txid_from_record(record).unwrap();
        known.push(txid);
        txs.insert(txid, record.clone());
    }
    MapLookup { known, txs }
}

#[test]
fn compact_block_normal_mempool_reassembly_and_missing_only_fetch() {
    let records = vec![record(1, 10), record(2, 11), record(3, 12)];
    let (block, regular) = build_block(records.clone());
    let parts = decode_block_v1(&block).unwrap();
    assert_eq!(&parts.txids[1..], &regular[..]);
    let compact = compact_block_for(&block, 7).unwrap();
    compact.validate_shape().unwrap();

    let all = lookup(&records);
    let mut manager = CompactBlockManager::new();
    let decision = manager
        .on_compact_block(compact.clone(), &all, &StrictOk, &SipHash24ShortId)
        .unwrap();
    assert_eq!(
        decision,
        CompactDecision::Reassembled {
            block_id: parts.block_id,
            block: block.clone(),
            acceptance: BlockAcceptance::Accepted
        }
    );

    // Only the first tx is in accepted/orphan/cache; the other two must be
    // requested by block-order indices 2 and 3 (coinbase is index 0).
    let mut partial = lookup(&records[..1]);
    partial.known = vec![regular[0]];
    let mut manager = CompactBlockManager::new();
    let decision = manager
        .on_compact_block(compact.clone(), &partial, &StrictOk, &SipHash24ShortId)
        .unwrap();
    assert_eq!(
        decision,
        CompactDecision::NeedTransactions {
            block_id: parts.block_id,
            indices: vec![2, 3]
        }
    );
    let decision = manager
        .on_block_txn(
            parts.block_id,
            vec![records[1].clone(), records[2].clone()],
            &partial,
            &StrictOk,
            &SipHash24ShortId,
        )
        .unwrap();
    assert_eq!(
        decision,
        CompactDecision::Reassembled {
            block_id: parts.block_id,
            block,
            acceptance: BlockAcceptance::Accepted
        }
    );
    assert_eq!(manager.pending_len(), 0);
}

#[test]
fn compact_collision_and_malformed_fall_back_to_getblock() {
    // Find two different tx records whose SipHash-like test short IDs collide.
    let mut pairs = Vec::new();
    'outer: for a in 0u16..256 {
        let first = record(a as u8, 4);
        let id = txid_from_record(&first).unwrap();
        for b in (a as u16 + 1)..256 {
            let second = record(b as u8, 4);
            let other = txid_from_record(&second).unwrap();
            if (id[0] & 0x03) == (other[0] & 0x03) {
                pairs = vec![first, second];
                break 'outer;
            }
        }
    }
    assert_eq!(pairs.len(), 2);
    let (block, regular) = build_block(pairs.clone());
    let parts = decode_block_v1(&block).unwrap();
    let coinbase = parts.coinbase.clone().unwrap();
    let nonce = 99u64;
    let short_ids = regular
        .iter()
        .map(|txid| HighSipHasher.short_id(&parts.block_id, nonce, txid))
        .collect();
    let compact = CompactBlock {
        header: parts.header,
        coinbase,
        nonce,
        short_ids,
    };
    let all = lookup(&pairs);
    let mut manager = CompactBlockManager::new();
    let decision = manager
        .on_compact_block(compact, &all, &StrictOk, &HighSipHasher)
        .unwrap();
    assert!(matches!(
        decision,
        CompactDecision::FallbackGetBlock {
            reason: CompactFallback::Collision { .. },
            ..
        }
    ));

    // Malformed compact coinbase (truncated) falls back rather than guessing.
    let good_records = vec![record(1, 10), record(2, 11)];
    let (block, _) = build_block(good_records.clone());
    let parts = decode_block_v1(&block).unwrap();
    let good = compact_block_for(&block, 8).unwrap();
    let mut bad = good.clone();
    bad.coinbase.truncate(10);
    let all = lookup(&good_records);
    let decision = manager
        .on_compact_block(bad, &all, &StrictOk, &SipHash24ShortId)
        .unwrap();
    assert!(matches!(
        decision,
        CompactDecision::FallbackGetBlock {
            reason: CompactFallback::Malformed(_),
            ..
        }
    ));

    // A wrong transaction in blocktxn is rejected and falls back.
    let mut partial = lookup(&good_records[..1]);
    partial.known = vec![txid_from_record(&good_records[0]).unwrap()];
    let mut manager = CompactBlockManager::new();
    let decision = manager
        .on_compact_block(good.clone(), &partial, &StrictOk, &SipHash24ShortId)
        .unwrap();
    assert!(matches!(decision, CompactDecision::NeedTransactions { .. }));
    let mut wrong = good_records[1].clone();
    wrong[0] ^= 0xff;
    let decision = manager
        .on_block_txn(
            parts.block_id,
            vec![wrong],
            &partial,
            &StrictOk,
            &SipHash24ShortId,
        )
        .unwrap();
    assert!(matches!(
        decision,
        CompactDecision::FallbackGetBlock {
            reason: CompactFallback::Malformed(_),
            ..
        }
    ));
}

#[test]
fn strict_validator_rejection_falls_back_instead_of_accepting() {
    let records = vec![record(1, 10), record(2, 11)];
    let (block, _) = build_block(records.clone());
    let compact = compact_block_for(&block, 42).unwrap();
    let all = lookup(&records);
    let mut manager = CompactBlockManager::new();
    let decision = manager
        .on_compact_block(compact, &all, &StrictReject, &SipHash24ShortId)
        .unwrap();
    assert!(matches!(
        decision,
        CompactDecision::FallbackGetBlock {
            reason: CompactFallback::StrictValidationFailed(_),
            ..
        }
    ));
}
