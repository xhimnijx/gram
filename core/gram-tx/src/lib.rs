#![forbid(unsafe_code)]

//! Fixed-arity proof-only shielded transactions and the backend-neutral
//! `ProofVerifier` integration contract.

use std::fmt;

use gram_codec::{CodecError, Decoder, Encoder};
use gram_types::{
    hash_tagged, Hash, CIPHERTEXT_LEN, DOMAIN_CT, DOMAIN_TXID, MAX_FEE, MIN_FEE, STATEMENT_DOMAIN,
    STATEMENT_LEN, TRANSACTION_VERSION,
};

pub const MAX_PROOF_BYTES: usize = 1_048_576;
pub const TX_FIXED_OVERHEAD: usize = 1 + 64 + 64 + 8 + 8 + 2 * 64 + 2 * (64 + CIPHERTEXT_LEN);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext(pub [u8; CIPHERTEXT_LEN]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    pub commitment: Hash,
    pub ciphertext: Ciphertext,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u8,
    pub chain_id: Hash,
    pub anchor_root: Hash,
    pub valid_until: u64,
    pub fee: u64,
    pub nullifiers: [Hash; 2],
    pub outputs: [TxOutput; 2],
    /// Opaque canonical proof bytes. Their interpretation belongs solely to
    /// the pinned `ProofVerifier` implementation.
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofVerifyError {
    InvalidStatementLength { actual: usize },
    InvalidProofEncoding,
    Rejected,
}

impl fmt::Display for ProofVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProofVerifyError {}

/// Backend-neutral integration boundary for Track B.
///
/// A verifier MUST accept only the exact 547-byte canonical statement produced
/// by `Transaction::statement`, reject any other length or layout, verify only
/// canonical proof bytes, and bind the complete statement and pinned verifier
/// identity. It MUST NOT trust proof-envelope metadata or accept other receipt
/// variants. The trait returns no witness data.
pub trait ProofVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError>;
}

pub fn h_ct(g: &Hash, output_index: u8, ct: &[u8]) -> Hash {
    hash_tagged(DOMAIN_CT, &[g, &[output_index], ct])
}

impl Transaction {
    /// Versioned proof journal, 547 bytes:
    /// domain || 0x00 || g || version || anchor || valid_until || fee ||
    /// nf1 || nf2 || C1 || Hct1 || C2 || Hct2.
    pub fn statement(&self) -> [u8; STATEMENT_LEN] {
        let mut out = Vec::with_capacity(STATEMENT_LEN);
        out.extend_from_slice(STATEMENT_DOMAIN);
        out.push(0);
        out.extend_from_slice(&self.chain_id);
        out.push(self.version);
        out.extend_from_slice(&self.anchor_root);
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        out.extend_from_slice(&self.fee.to_le_bytes());
        for nf in &self.nullifiers {
            out.extend_from_slice(nf);
        }
        for (j, output) in self.outputs.iter().enumerate() {
            out.extend_from_slice(&output.commitment);
            out.extend_from_slice(&h_ct(&self.chain_id, j as u8, &output.ciphertext.0));
        }
        out.try_into().expect("statement layout is exactly 547 bytes")
    }

    /// Proof-independent state effect. Ciphertexts are included in full.
    pub fn txid(&self) -> Hash {
        let mut e = Encoder::with_capacity(TX_FIXED_OVERHEAD);
        e.put_fixed(&self.chain_id);
        e.put_u8(self.version);
        e.put_fixed(&self.anchor_root);
        e.put_u64(self.valid_until);
        e.put_u64(self.fee);
        e.put_fixed(&self.nullifiers[0]);
        e.put_fixed(&self.nullifiers[1]);
        for output in &self.outputs {
            e.put_fixed(&output.commitment);
            e.put_fixed(&output.ciphertext.0);
        }
        hash_tagged(DOMAIN_TXID, &[&e.finish()])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(TX_FIXED_OVERHEAD + 4 + self.proof.len());
        e.put_u8(self.version);
        e.put_fixed(&self.chain_id);
        e.put_fixed(&self.anchor_root);
        e.put_u64(self.valid_until);
        e.put_u64(self.fee);
        e.put_fixed(&self.nullifiers[0]);
        e.put_fixed(&self.nullifiers[1]);
        for output in &self.outputs {
            e.put_fixed(&output.commitment);
            e.put_fixed(&output.ciphertext.0);
        }
        e.put_bytes(&self.proof);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TxDecodeError> {
        let mut d = Decoder::new(bytes);
        let version = d.u8().map_err(TxDecodeError::Codec)?;
        if version != TRANSACTION_VERSION {
            return Err(TxDecodeError::UnsupportedVersion(version));
        }
        let chain_id = d.take_fixed().map_err(TxDecodeError::Codec)?;
        let anchor_root = d.take_fixed().map_err(TxDecodeError::Codec)?;
        let valid_until = d.u64().map_err(TxDecodeError::Codec)?;
        let fee = d.u64().map_err(TxDecodeError::Codec)?;
        if fee < MIN_FEE || fee > MAX_FEE {
            return Err(TxDecodeError::InvalidFee(fee));
        }
        let nullifiers = [
            d.take_fixed().map_err(TxDecodeError::Codec)?,
            d.take_fixed().map_err(TxDecodeError::Codec)?,
        ];
        let mut outputs: [TxOutput; 2] = [
            TxOutput {
                commitment: [0u8; 64],
                ciphertext: Ciphertext([0u8; CIPHERTEXT_LEN]),
            },
            TxOutput {
                commitment: [0u8; 64],
                ciphertext: Ciphertext([0u8; CIPHERTEXT_LEN]),
            },
        ];
        for output in &mut outputs {
            output.commitment = d.take_fixed().map_err(TxDecodeError::Codec)?;
            output.ciphertext.0 = d.take_fixed().map_err(TxDecodeError::Codec)?;
        }
        let proof = d
            .bytes(MAX_PROOF_BYTES)
            .map_err(TxDecodeError::Codec)?
            .to_vec();
        d.finish().map_err(TxDecodeError::Codec)?;
        let tx = Self {
            version,
            chain_id,
            anchor_root,
            valid_until,
            fee,
            nullifiers,
            outputs,
            proof,
        };
        tx.validate_shape().map_err(TxDecodeError::InvalidShape)?;
        Ok(tx)
    }

    pub fn validate_shape(&self) -> Result<(), TxError> {
        if self.version != TRANSACTION_VERSION {
            return Err(TxError::UnsupportedVersion);
        }
        if self.fee < MIN_FEE || self.fee > MAX_FEE {
            return Err(TxError::InvalidFee);
        }
        if self.proof.len() > MAX_PROOF_BYTES {
            return Err(TxError::ProofTooLarge);
        }
        if self.nullifiers[0] == self.nullifiers[1] {
            return Err(TxError::DuplicateNullifier);
        }
        if self.outputs[0].commitment == self.outputs[1].commitment {
            return Err(TxError::DuplicateCommitment);
        }
        Ok(())
    }

    pub fn verify_with<V: ProofVerifier + ?Sized>(&self, verifier: &V) -> Result<(), TxError> {
        self.validate_shape()?;
        let statement = self.statement();
        verifier
            .verify(&statement, &self.proof)
            .map_err(TxError::ProofRejected)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxError {
    UnsupportedVersion,
    InvalidFee,
    ProofTooLarge,
    DuplicateNullifier,
    DuplicateCommitment,
    ProofRejected(ProofVerifyError),
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TxError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxDecodeError {
    Codec(CodecError),
    UnsupportedVersion(u8),
    InvalidFee(u64),
    InvalidShape(TxError),
}

impl fmt::Display for TxDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TxDecodeError {}

#[cfg(test)]
struct MockProofVerifier {
    expected_statement: [u8; STATEMENT_LEN],
    proof: Vec<u8>,
}

#[cfg(test)]
impl ProofVerifier for MockProofVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError> {
        if canonical_statement.len() != STATEMENT_LEN {
            return Err(ProofVerifyError::InvalidStatementLength {
                actual: canonical_statement.len(),
            });
        }
        if canonical_proof != self.proof || canonical_statement != self.expected_statement {
            return Err(ProofVerifyError::Rejected);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx() -> Transaction {
        Transaction {
            version: TRANSACTION_VERSION,
            chain_id: [1u8; 64],
            anchor_root: [2u8; 64],
            valid_until: 50,
            fee: 5,
            nullifiers: [[3u8; 64], [4u8; 64]],
            outputs: [
                TxOutput {
                    commitment: [5u8; 64],
                    ciphertext: Ciphertext([6u8; CIPHERTEXT_LEN]),
                },
                TxOutput {
                    commitment: [7u8; 64],
                    ciphertext: Ciphertext([8u8; CIPHERTEXT_LEN]),
                },
            ],
            proof: vec![9u8; 20],
        }
    }

    #[test]
    fn statement_is_exact_layout_and_length() {
        let tx = tx();
        let statement = tx.statement();
        assert_eq!(statement.len(), 547);
        let prefix = STATEMENT_DOMAIN.len();
        assert_eq!(&statement[..prefix], STATEMENT_DOMAIN);
        assert_eq!(statement[prefix], 0);
        let g_start = prefix + 1;
        assert_eq!(&statement[g_start..g_start + 64], &tx.chain_id);
        assert_eq!(statement[g_start + 64], 0);
        let h1 = h_ct(&tx.chain_id, 0, &tx.outputs[0].ciphertext.0);
        let h2 = h_ct(&tx.chain_id, 1, &tx.outputs[1].ciphertext.0);
        let nf_start = g_start + 64 + 1 + 64 + 8 + 8;
        let c1 = nf_start + 128;
        assert_eq!(&statement[c1..c1 + 64], &tx.outputs[0].commitment);
        assert_eq!(&statement[c1 + 64..c1 + 128], &h1);
        assert_eq!(&statement[c1 + 128..c1 + 192], &tx.outputs[1].commitment);
        assert_eq!(&statement[c1 + 192..c1 + 256], &h2);
    }

    #[test]
    fn codec_roundtrip_is_canonical() {
        let tx = tx();
        let bytes = tx.encode();
        assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            Transaction::decode(&trailing),
            Err(TxDecodeError::Codec(CodecError::TrailingBytes))
        );
        let mut bad_version = bytes.clone();
        bad_version[0] = 1;
        assert_eq!(
            Transaction::decode(&bad_version),
            Err(TxDecodeError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn txid_is_independent_of_proof_bytes_and_statement_is_proof_free() {
        let a = tx();
        let mut b = a.clone();
        b.proof[0] ^= 1;
        assert_eq!(a.txid(), b.txid());
        assert_eq!(a.statement(), b.statement());
        let mut c = a.clone();
        c.outputs[1].ciphertext.0[10] ^= 1;
        assert_ne!(a.txid(), c.txid());
    }

    #[test]
    fn mock_is_test_only_and_rejects_wrong_inputs() {
        let tx = tx();
        let verifier = MockProofVerifier {
            expected_statement: tx.statement(),
            proof: tx.proof.clone(),
        };
        assert_eq!(tx.verify_with(&verifier), Ok(()));
        assert!(matches!(
            verifier.verify(&[0u8; 553], b"x"),
            Err(ProofVerifyError::InvalidStatementLength { actual: 553 })
        ));
        let mut wrong = tx.clone();
        wrong.proof[0] ^= 1;
        assert_eq!(
            wrong.verify_with(&verifier),
            Err(TxError::ProofRejected(ProofVerifyError::Rejected))
        );
    }

    #[test]
    fn deterministic_roundtrip_property_over_256_generated_transactions() {
        for i in 0..256u64 {
            let b = i as u8;
            let tx = Transaction {
                version: 0,
                chain_id: [b; 64],
                anchor_root: [b.wrapping_add(1); 64],
                valid_until: i.wrapping_mul(17),
                fee: 1 + i % MAX_FEE,
                nullifiers: [
                    [b.wrapping_add(2); 64],
                    [b.wrapping_add(3); 64],
                ],
                outputs: [
                    TxOutput {
                        commitment: [b.wrapping_add(4); 64],
                        ciphertext: Ciphertext([b.wrapping_add(5); CIPHERTEXT_LEN]),
                    },
                    TxOutput {
                        commitment: [b.wrapping_add(6); 64],
                        ciphertext: Ciphertext([b.wrapping_add(7); CIPHERTEXT_LEN]),
                    },
                ],
                proof: (0..(i as usize % 64)).map(|j| j as u8).collect(),
            };
            let encoded = tx.encode();
            let decoded = Transaction::decode(&encoded).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(tx.statement().len(), 547);
            let mut altered = tx.clone();
            altered.proof.push(0xff);
            assert_eq!(altered.txid(), tx.txid());
            assert_eq!(altered.statement(), tx.statement());
        }
    }
}
