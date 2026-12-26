use gram_codec::{Decoder, Encoder};
use gram_tx::Transaction;
use gram_types::{hash_tagged, Hash};

use crate::{
    ConsensusError, BLOCK_VERSION, DOMAIN_BLOCK_HASH, DOMAIN_GENESIS_BLOCK, DOMAIN_TX_ROOT,
    MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_TX_BYTES,
};

/// A canonical full block. It has no timestamp, coinbase, subsidy, reward,
/// governance field or signature: validator authority is carried by signed
/// proposals and precommit certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub version: u8,
    pub chain_id: Hash,
    pub height: u64,
    pub parent_hash: Hash,
    pub transactions: Vec<Transaction>,
    pub tx_root: Hash,
    pub state_root: Hash,
}

/// The genesis block hash is distinct from the pre-state chain identifier `g`.
pub fn genesis_block_hash(chain_id: &Hash, genesis_state_root: &Hash) -> Hash {
    hash_tagged(DOMAIN_GENESIS_BLOCK, &[chain_id, genesis_state_root])
}

pub fn transaction_root(transactions: &[Transaction]) -> Hash {
    let mut e = Encoder::new();
    e.put_u32(transactions.len() as u32);
    for tx in transactions {
        let bytes = tx.encode();
        e.put_bytes(&bytes);
    }
    hash_tagged(DOMAIN_TX_ROOT, &[&e.finish()])
}

impl Block {
    /// Constructs a block with the canonical roots derived from the ordered
    /// full transactions and the supplied post-state root.
    pub fn new(
        chain_id: Hash,
        height: u64,
        parent_hash: Hash,
        state_root: Hash,
        transactions: Vec<Transaction>,
    ) -> Result<Self, ConsensusError> {
        let tx_root = transaction_root(&transactions);
        let block = Self {
            version: BLOCK_VERSION,
            chain_id,
            height,
            parent_hash,
            transactions,
            tx_root,
            state_root,
        };
        block.validate_structure()?;
        Ok(block)
    }

    /// Canonical full-block encoding. Transaction bodies include their complete
    /// proof bytes and ciphertexts; blocks do not commit merely the effect ID.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(self.version);
        e.put_fixed(&self.chain_id);
        e.put_u64(self.height);
        e.put_fixed(&self.parent_hash);
        e.put_u32(self.transactions.len() as u32);
        for tx in &self.transactions {
            let bytes = tx.encode();
            e.put_bytes(&bytes);
        }
        e.put_fixed(&self.tx_root);
        e.put_fixed(&self.state_root);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(ConsensusError::BlockTooLarge {
                actual: bytes.len(),
                max: MAX_BLOCK_BYTES,
            });
        }
        let mut d = Decoder::new(bytes);
        let version = d.u8()?;
        if version != BLOCK_VERSION {
            return Err(ConsensusError::UnsupportedBlockVersion(version));
        }
        let chain_id = d.take_fixed()?;
        let height = d.u64()?;
        let parent_hash = d.take_fixed()?;
        let count = d.u32()? as usize;
        if count > MAX_BLOCK_TXS {
            return Err(ConsensusError::TooManyTransactions {
                actual: count,
                max: MAX_BLOCK_TXS,
            });
        }
        let mut transactions = Vec::with_capacity(count);
        for _ in 0..count {
            let tx_bytes = d.bytes(MAX_TX_BYTES)?;
            transactions.push(Transaction::decode(tx_bytes)?);
        }
        let tx_root: Hash = d.take_fixed()?;
        let state_root: Hash = d.take_fixed()?;
        d.finish()?;
        let block = Self {
            version,
            chain_id,
            height,
            parent_hash,
            transactions,
            tx_root,
            state_root,
        };
        block.validate_structure()?;
        Ok(block)
    }

    /// Structural and size checks that do not depend on a parent state or proof
    /// verification. `gram-node` performs state-root, anchor, expiry, overlay
    /// and proof checks through `gram-state`.
    pub fn validate_structure(&self) -> Result<(), ConsensusError> {
        if self.version != BLOCK_VERSION {
            return Err(ConsensusError::UnsupportedBlockVersion(self.version));
        }
        if self.transactions.len() > MAX_BLOCK_TXS {
            return Err(ConsensusError::TooManyTransactions {
                actual: self.transactions.len(),
                max: MAX_BLOCK_TXS,
            });
        }
        for tx in &self.transactions {
            if tx.chain_id != self.chain_id {
                return Err(ConsensusError::BlockWrongChain);
            }
        }
        let actual_root = transaction_root(&self.transactions);
        if actual_root != self.tx_root {
            return Err(ConsensusError::TransactionRootMismatch);
        }
        let encoded = self.encode();
        if encoded.len() > MAX_BLOCK_BYTES {
            return Err(ConsensusError::BlockTooLarge {
                actual: encoded.len(),
                max: MAX_BLOCK_BYTES,
            });
        }
        Ok(())
    }

    /// Hash of the canonical full block (including every transaction proof).
    pub fn hash(&self) -> Hash {
        hash_tagged(DOMAIN_BLOCK_HASH, &[&self.encode()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_tx::{Ciphertext, TxOutput};
    use gram_types::{CIPHERTEXT_LEN, TRANSACTION_VERSION};

    fn tx(chain_id: Hash, tag: u8) -> Transaction {
        Transaction {
            version: TRANSACTION_VERSION,
            chain_id,
            anchor_root: [tag.wrapping_add(30); 64],
            valid_until: 100,
            fee: 5,
            nullifiers: [[tag.wrapping_add(1); 64], [tag.wrapping_add(2); 64]],
            outputs: [
                TxOutput {
                    commitment: [tag.wrapping_add(3); 64],
                    ciphertext: Ciphertext([tag.wrapping_add(4); CIPHERTEXT_LEN]),
                },
                TxOutput {
                    commitment: [tag.wrapping_add(5); 64],
                    ciphertext: Ciphertext([tag.wrapping_add(6); CIPHERTEXT_LEN]),
                },
            ],
            proof: vec![tag; 31],
        }
    }

    #[test]
    fn block_roundtrips_and_commits_full_transaction_bytes() {
        let chain = [7u8; 64];
        let txs = vec![tx(chain, 1), tx(chain, 2)];
        let block = Block::new(chain, 9, [8u8; 64], [9u8; 64], txs.clone()).unwrap();
        let bytes = block.encode();
        assert!(bytes.len() <= MAX_BLOCK_BYTES);
        let decoded = Block::decode(&bytes).unwrap();
        assert_eq!(decoded, block);
        assert_eq!(block.tx_root, transaction_root(&txs));
        assert_eq!(block.hash(), decoded.hash());

        let mut changed = txs.clone();
        changed[0].proof[0] ^= 1;
        let changed = Block::new(chain, 9, [8u8; 64], [9u8; 64], changed).unwrap();
        assert_ne!(changed.tx_root, block.tx_root);
        assert_ne!(changed.hash(), block.hash());
        // The proof-free effect ID of the changed transaction is unchanged.
        assert_eq!(changed.transactions[0].txid(), txs[0].txid());
        assert_ne!(changes_state(&block), changes_state(&changed));
    }

    fn changes_state(block: &Block) -> Hash {
        block.hash()
    }

    #[test]
    fn block_rejects_trailing_bytes_bad_version_root_count_and_oversize() {
        let chain = [7u8; 64];
        let block = Block::new(chain, 1, [0u8; 64], [1u8; 64], vec![tx(chain, 1)]).unwrap();
        let mut bytes = block.encode();
        bytes.push(0);
        assert!(matches!(Block::decode(&bytes), Err(ConsensusError::Codec(_))));
        let mut bad = block.clone();
        bad.tx_root[0] ^= 1;
        assert_eq!(bad.validate_structure(), Err(ConsensusError::TransactionRootMismatch));
        let mut too_many = block.clone();
        too_many.transactions = (0..9u8).map(|i| tx(chain, i)).collect();
        assert_eq!(
            too_many.validate_structure(),
            Err(ConsensusError::TooManyTransactions { actual: 9, max: 8 })
        );
        let oversize = vec![0u8; MAX_BLOCK_BYTES + 1];
        assert!(matches!(
            Block::decode(&oversize),
            Err(ConsensusError::BlockTooLarge { .. })
        ));
        let mut wrong = block.clone();
        wrong.version = 1;
        assert_eq!(wrong.validate_structure(), Err(ConsensusError::UnsupportedBlockVersion(1)));
    }

    #[test]
    fn genesis_hash_is_separate_from_chain_id_and_depends_on_state_root() {
        let chain = [1u8; 64];
        let root = [2u8; 64];
        let h = genesis_block_hash(&chain, &root);
        assert_ne!(h, chain);
        assert_ne!(h, genesis_block_hash(&chain, &[3u8; 64]));
        assert_ne!(h, genesis_block_hash(&[4u8; 64], &root));
    }
}
