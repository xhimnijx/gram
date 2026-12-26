#![forbid(unsafe_code)]

//! Length-framed, ML-DSA-87-authenticated validator transport and the public
//! anonymous transaction submission edge.
//!
//! Validator envelopes use their own P2P key hierarchy and FIPS 204 context;
//! they are not consensus votes. The anonymous edge is deliberately not a
//! validator-authenticated link: a submission frame contains only canonical
//! transaction bytes. No caller identifier, IP, cookie or rate key is attached
//! to the transaction or written to any log by this crate.

use std::fmt;

use gram_codec::{CodecError, Decoder, Encoder};
use gram_consensus::MAX_CONSENSUS_MESSAGE_BYTES;
use gram_crypto::ml_dsa_validator_only::{sign, verify};
use gram_crypto::{
    ML_DSA_87_PRIVATE_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use gram_mempool::{Admission, Mempool, MempoolError, RateKey};
use gram_state::State;
use gram_tx::ProofVerifier;
use gram_types::{hash_tagged, Hash};

pub const WIRE_VERSION: u8 = 0;
pub const LENGTH_PREFIX_BYTES: usize = 4;
pub const VALIDATOR_COUNT: usize = 4;
/// Hard frame-payload bound. It covers the largest signed proposal with
/// envelope overhead, without letting an unauthenticated length field allocate
/// an unbounded buffer.
pub const MAX_FRAME_BYTES: usize = MAX_CONSENSUS_MESSAGE_BYTES + 8 * 1024;
/// Envelope payloads are consensus messages (or bounded application messages).
pub const MAX_PEER_PAYLOAD_BYTES: usize = MAX_CONSENSUS_MESSAGE_BYTES;
/// A public submission payload is exactly one bounded canonical transaction.
pub const MAX_SUBMISSION_PAYLOAD_BYTES: usize = gram_mempool::MAX_MEMPOOL_TX_BYTES;
pub const MAX_SUBMISSION_FRAME_BYTES: usize =
    LENGTH_PREFIX_BYTES + MAX_SUBMISSION_PAYLOAD_BYTES;

pub const DOMAIN_PEER_ENVELOPE: &str = "gram/v0/p2p/validator-envelope";
pub const PEER_ENVELOPE_CONTEXT: &[u8] = b"gram/v0/p2p/validator";
pub const PEER_KEY_COUNT: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Codec(CodecError),
    ZeroLengthFrame,
    FrameLimitExceeded { declared: usize, max: usize },
    IncompleteFrame,
    FrameLengthMismatch { declared: usize, available: usize },
    FrameTooLarge { actual: usize, max: usize },
    InvalidEnvelopeVersion(u8),
    InvalidSender(u8),
    InvalidPeerKeyCount(usize),
    DuplicatePeerKey(usize),
    PayloadTooLarge { actual: usize, max: usize },
    SigningFailed,
    RandomFailed,
    InvalidSignature { sender: u8 },
    SubmissionTooLarge { actual: usize, max: usize },
    Mempool(MempoolError),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NetError {}

impl From<CodecError> for NetError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

impl From<MempoolError> for NetError {
    fn from(value: MempoolError) -> Self {
        Self::Mempool(value)
    }
}

/// Streaming decoder for `u32_le length || payload` frames. The buffer holds
/// at most one bounded frame plus its prefix regardless of how a caller splits
/// or coalesces TCP-like chunks.
#[derive(Clone, Debug)]
pub struct FrameDecoder {
    max_frame: usize,
    buffer: Vec<u8>,
    expected: Option<usize>,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::with_max_frame(MAX_FRAME_BYTES)
    }

    pub fn with_max_frame(max_frame: usize) -> Self {
        Self {
            max_frame: max_frame.min(MAX_FRAME_BYTES),
            buffer: Vec::new(),
            expected: None,
        }
    }

    pub fn max_frame(&self) -> usize {
        self.max_frame
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Feeds an arbitrary chunk and returns every complete frame, in order.
    /// Invalid declared lengths fail immediately before body allocation.
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<Vec<Vec<u8>>, NetError> {
        let mut frames = Vec::new();
        while !chunk.is_empty() {
            if self.expected.is_none() {
                let need = LENGTH_PREFIX_BYTES.saturating_sub(self.buffer.len());
                let take = need.min(chunk.len());
                self.buffer.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if self.buffer.len() < LENGTH_PREFIX_BYTES {
                    break;
                }
                let declared = u32::from_le_bytes([
                    self.buffer[0],
                    self.buffer[1],
                    self.buffer[2],
                    self.buffer[3],
                ]) as usize;
                if declared == 0 {
                    self.reset();
                    return Err(NetError::ZeroLengthFrame);
                }
                if declared > self.max_frame {
                    self.reset();
                    return Err(NetError::FrameLimitExceeded {
                        declared,
                        max: self.max_frame,
                    });
                }
                self.expected = Some(declared);
            }
            let expected = self
                .expected
                .expect("expected length is set while parsing a frame");
            let have = self.buffer.len() - LENGTH_PREFIX_BYTES;
            let need = expected.saturating_sub(have);
            let take = need.min(chunk.len());
            self.buffer.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            if self.buffer.len() - LENGTH_PREFIX_BYTES == expected {
                let frame = self.buffer[LENGTH_PREFIX_BYTES..].to_vec();
                self.reset();
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// Rejects a truncated frame or leftover prefix at EOF.
    pub fn finish(&self) -> Result<(), NetError> {
        if self.buffer.is_empty() && self.expected.is_none() {
            Ok(())
        } else {
            Err(NetError::IncompleteFrame)
        }
    }

    fn reset(&mut self) {
        self.buffer.clear();
        self.expected = None;
    }
}

/// Encodes one frame with a `u32` little-endian payload length. Zero-length
/// frames are rejected.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, NetError> {
    if payload.is_empty() {
        return Err(NetError::ZeroLengthFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(LENGTH_PREFIX_BYTES + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses exactly one frame and rejects truncation or trailing bytes.
pub fn decode_frame_exact(bytes: &[u8]) -> Result<&[u8], NetError> {
    if bytes.len() < LENGTH_PREFIX_BYTES {
        return Err(NetError::IncompleteFrame);
    }
    let declared = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if declared == 0 {
        return Err(NetError::ZeroLengthFrame);
    }
    if declared > MAX_FRAME_BYTES {
        return Err(NetError::FrameLimitExceeded {
            declared,
            max: MAX_FRAME_BYTES,
        });
    }
    let available = bytes.len() - LENGTH_PREFIX_BYTES;
    if available < declared {
        return Err(NetError::IncompleteFrame);
    }
    if available != declared {
        return Err(NetError::FrameLengthMismatch {
            declared,
            available,
        });
    }
    Ok(&bytes[LENGTH_PREFIX_BYTES..])
}

/// Ordered P2P verification keys, distinct from consensus voting keys. In Phase
/// 4 this registry is local validator configuration; the state-chain-ID
/// preimage continues to contain only consensus keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKeySet {
    keys: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
}

impl PeerKeySet {
    pub fn from_public_keys(
        keys: &[[u8; ML_DSA_87_PUBLIC_KEY_LEN]],
    ) -> Result<Self, NetError> {
        if keys.len() != PEER_KEY_COUNT {
            return Err(NetError::InvalidPeerKeyCount(keys.len()));
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].iter().any(|previous| previous == key) {
                return Err(NetError::DuplicatePeerKey(index));
            }
        }
        Ok(Self {
            keys: keys.to_vec(),
        })
    }

    pub fn public_key(&self, sender: u8) -> Result<&[u8; ML_DSA_87_PUBLIC_KEY_LEN], NetError> {
        self.keys
            .get(sender as usize)
            .ok_or(NetError::InvalidSender(sender))
    }
}

/// Signed validator-to-validator envelope. It contains no timestamp, IP or
/// caller identifier, only the fixed sender validator index and opaque payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorEnvelope {
    pub version: u8,
    pub sender: u8,
    pub payload: Vec<u8>,
    pub signature: [u8; ML_DSA_87_SIGNATURE_LEN],
}

impl ValidatorEnvelope {
    pub fn digest(&self) -> Hash {
        hash_tagged(
            DOMAIN_PEER_ENVELOPE,
            &[&[self.version], &[self.sender], &self.payload],
        )
    }

    pub fn sign(
        sender: u8,
        payload: Vec<u8>,
        signing_key: &[u8; ML_DSA_87_PRIVATE_KEY_LEN],
    ) -> Result<Self, NetError> {
        if sender as usize >= PEER_KEY_COUNT {
            return Err(NetError::InvalidSender(sender));
        }
        if payload.len() > MAX_PEER_PAYLOAD_BYTES {
            return Err(NetError::PayloadTooLarge {
                actual: payload.len(),
                max: MAX_PEER_PAYLOAD_BYTES,
            });
        }
        let mut envelope = Self {
            version: WIRE_VERSION,
            sender,
            payload,
            signature: [0u8; ML_DSA_87_SIGNATURE_LEN],
        };
        let mut randomness = [0u8; 32];
        getrandom::fill(&mut randomness).map_err(|_| NetError::RandomFailed)?;
        envelope.signature = sign(
            signing_key,
            &envelope.digest(),
            PEER_ENVELOPE_CONTEXT,
            &randomness,
        )
        .map_err(|_| NetError::SigningFailed)?;
        Ok(envelope)
    }

    pub fn verify(&self, peers: &PeerKeySet) -> Result<(), NetError> {
        if self.version != WIRE_VERSION {
            return Err(NetError::InvalidEnvelopeVersion(self.version));
        }
        let key = peers.public_key(self.sender)?;
        if !verify(
            key,
            &self.digest(),
            PEER_ENVELOPE_CONTEXT,
            &self.signature,
        ) {
            return Err(NetError::InvalidSignature {
                sender: self.sender,
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(self.version);
        e.put_u8(self.sender);
        e.put_bytes(&self.payload);
        e.put_fixed(&self.signature);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() > MAX_PEER_PAYLOAD_BYTES + 8 * 1024 {
            return Err(NetError::PayloadTooLarge {
                actual: bytes.len(),
                max: MAX_PEER_PAYLOAD_BYTES + 8 * 1024,
            });
        }
        let mut d = Decoder::new(bytes);
        let version = d.u8()?;
        if version != WIRE_VERSION {
            return Err(NetError::InvalidEnvelopeVersion(version));
        }
        let sender = d.u8()?;
        let payload = d.bytes(MAX_PEER_PAYLOAD_BYTES)?.to_vec();
        let signature = d.take_fixed()?;
        d.finish()?;
        Ok(Self {
            version,
            sender,
            payload,
            signature,
        })
    }
}

/// Signs an arbitrary bounded payload and wraps the envelope in one length
/// frame, ready for a validator-authenticated peer link.
pub fn seal_validator_frame(
    sender: u8,
    signing_key: &[u8; ML_DSA_87_PRIVATE_KEY_LEN],
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    let envelope = ValidatorEnvelope::sign(sender, payload.to_vec(), signing_key)?;
    let encoded = envelope.encode();
    if encoded.len() > MAX_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: encoded.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    encode_frame(&encoded)
}

/// Opens exactly one framed envelope, verifies the sender's ML-DSA-87
/// signature against the P2P registry, and returns the authenticated envelope.
pub fn open_validator_frame(
    peers: &PeerKeySet,
    framed: &[u8],
) -> Result<ValidatorEnvelope, NetError> {
    let payload = decode_frame_exact(framed)?;
    let envelope = ValidatorEnvelope::decode(payload)?;
    envelope.verify(peers)?;
    Ok(envelope)
}

/// Public submission unit. It has no sender, peer, IP, cookie or validator
/// identity field: exactly the canonical transaction bytes are carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionFrame {
    pub transaction: Vec<u8>,
}

impl SubmissionFrame {
    pub fn new(transaction: Vec<u8>) -> Result<Self, NetError> {
        if transaction.len() > MAX_SUBMISSION_PAYLOAD_BYTES {
            return Err(NetError::SubmissionTooLarge {
                actual: transaction.len(),
                max: MAX_SUBMISSION_PAYLOAD_BYTES,
            });
        }
        Ok(Self { transaction })
    }

    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        encode_frame(&self.transaction)
    }

    /// Decodes one exact length-framed submission. Size and framing are checked
    /// before any canonical transaction decoding or proof work.
    pub fn decode(framed: &[u8]) -> Result<Self, NetError> {
        let payload = decode_frame_exact(framed)?;
        if payload.len() > MAX_SUBMISSION_PAYLOAD_BYTES {
            return Err(NetError::SubmissionTooLarge {
                actual: payload.len(),
                max: MAX_SUBMISSION_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            transaction: payload.to_vec(),
        })
    }
}

/// The anonymous public edge. `RateKey` is consumed transiently by the bounded
/// rate limiter and is never stored with the transaction or forwarded with it.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnonymousSubmissionEndpoint;

impl AnonymousSubmissionEndpoint {
    pub fn decode(&self, framed: &[u8]) -> Result<SubmissionFrame, NetError> {
        SubmissionFrame::decode(framed)
    }

    /// Validator authentication is not required here. The raw transaction is
    /// subject to the mempool's structural bounds, logical-tick quota and
    /// bounded proof verification before it can become a block candidate.
    pub fn submit<V: ProofVerifier + ?Sized>(
        &self,
        mempool: &mut Mempool,
        state: &State,
        verifier: &V,
        rate_key: RateKey,
        now: u64,
        framed: &[u8],
    ) -> Result<Admission, NetError> {
        let submission = self.decode(framed)?;
        mempool
            .admit_raw_and_verify(&submission.transaction, state, rate_key, now, verifier)
            .map_err(NetError::Mempool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_crypto::ml_dsa_validator_only::{generate_key_pair, MlDsaKeyPair};
    use gram_mempool::{MempoolConfig, CANONICAL_PROOF_BYTES};
    use gram_state::{GenesisAllocation, GenesisConfig};
    use gram_tx::{Ciphertext, ProofVerifyError, Transaction, TxOutput};
    use gram_types::{
        CIPHERTEXT_LEN, ML_DSA_87_PUBLIC_KEY_LEN, STATEMENT_LEN, TRANSACTION_VERSION,
    };

    struct AcceptAll;
    impl ProofVerifier for AcceptAll {
        fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
            if statement.len() != STATEMENT_LEN {
                return Err(ProofVerifyError::InvalidStatementLength {
                    actual: statement.len(),
                });
            }
            if proof.len() != CANONICAL_PROOF_BYTES {
                return Err(ProofVerifyError::InvalidProofEncoding);
            }
            Ok(())
        }
    }

    fn p2p_keys() -> (Vec<MlDsaKeyPair>, PeerKeySet) {
        let keys: Vec<MlDsaKeyPair> = (1u8..=4)
            .map(|seed| generate_key_pair(&[seed.wrapping_mul(11); 32]))
            .collect();
        let public: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = keys
            .iter()
            .map(|pair| pair.verification_key)
            .collect();
        (keys, PeerKeySet::from_public_keys(&public).unwrap())
    }

    fn state() -> State {
        State::genesis(
            &GenesisConfig {
                protocol_version: 0,
                network_label: b"gram-net-unit".to_vec(),
                genesis_validator_pubkeys: (1u8..=4)
                    .map(|b| [b; ML_DSA_87_PUBLIC_KEY_LEN])
                    .collect(),
                genesis_nonce: 12,
            },
            &[GenesisAllocation {
                commitment: [0x44u8; 64],
                value: 1_000_000,
            }],
        )
        .unwrap()
    }

    fn tx(state: &State) -> Transaction {
        Transaction {
            version: TRANSACTION_VERSION,
            chain_id: state.chain_id(),
            anchor_root: state.note_root(),
            valid_until: 10,
            fee: 5,
            nullifiers: [[0x51u8; 64], [0x52u8; 64]],
            outputs: [
                TxOutput {
                    commitment: [0x61u8; 64],
                    ciphertext: Ciphertext([3u8; CIPHERTEXT_LEN]),
                },
                TxOutput {
                    commitment: [0x62u8; 64],
                    ciphertext: Ciphertext([4u8; CIPHERTEXT_LEN]),
                },
            ],
            proof: vec![0xAB; CANONICAL_PROOF_BYTES],
        }
    }

    #[test]
    fn frame_decoder_handles_fragmentation_coalescing_and_multiple_frames() {
        let first = encode_frame(b"hello").unwrap();
        let second = encode_frame(b"world").unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(&first);
        stream.extend_from_slice(&second);
        let mut decoder = FrameDecoder::new();
        let mut got = Vec::new();
        for byte in &stream {
            got.extend(decoder.push(std::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(got, vec![b"hello".to_vec(), b"world".to_vec()]);
        decoder.finish().unwrap();
        assert_eq!(decode_frame_exact(&first).unwrap(), b"hello");
        assert_eq!(
            decode_frame_exact(&[first.clone(), second.clone()].concat()),
            Err(NetError::FrameLengthMismatch {
                declared: 5,
                available: 14
            })
        );
    }

    #[test]
    fn frame_decoder_rejects_zero_oversize_incomplete_and_eof_truncation() {
        let mut decoder = FrameDecoder::new();
        assert_eq!(decoder.push(&[0, 0, 0, 0]), Err(NetError::ZeroLengthFrame));
        let mut decoder = FrameDecoder::new();
        assert_eq!(
            decoder.push(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes()),
            Err(NetError::FrameLimitExceeded {
                declared: MAX_FRAME_BYTES + 1,
                max: MAX_FRAME_BYTES
            })
        );
        let mut decoder = FrameDecoder::with_max_frame(8);
        assert_eq!(
            decoder.push(&[9, 0, 0, 0]),
            Err(NetError::FrameLimitExceeded {
                declared: 9,
                max: 8
            })
        );
        let mut decoder = FrameDecoder::new();
        assert!(decoder.push(&[5, 0, 0, 0, 1, 2]).unwrap().is_empty());
        assert_eq!(decoder.finish(), Err(NetError::IncompleteFrame));
        assert_eq!(decode_frame_exact(&[5, 0, 0, 0, 1]), Err(NetError::IncompleteFrame));
        assert!(encode_frame(&[]).is_err());
    }

    #[test]
    fn validator_frames_are_authenticated_and_bound_to_sender_and_payload() {
        let (keys, peers) = p2p_keys();
        let payload = b"consensus payload".to_vec();
        let frame = seal_validator_frame(2, &keys[2].signing_key, &payload).unwrap();
        let opened = open_validator_frame(&peers, &frame).unwrap();
        assert_eq!(opened.sender, 2);
        assert_eq!(opened.payload, payload);
        assert_eq!(ValidatorEnvelope::decode(&opened.encode()).unwrap(), opened);

        let mut tampered = frame.clone();
        // Flip one payload byte inside the framed envelope.
        let env_len = MAX_PEER_PAYLOAD_BYTES; // unused placeholder to keep offsets local
        let _ = env_len;
        let payload_at = LENGTH_PREFIX_BYTES + 2 + LENGTH_PREFIX_BYTES;
        tampered[payload_at] ^= 1;
        assert!(matches!(
            open_validator_frame(&peers, &tampered),
            Err(NetError::InvalidSignature { sender: 2 })
        ));
        let mut moved = opened.clone();
        moved.sender = 0;
        assert!(matches!(
            moved.verify(&peers),
            Err(NetError::InvalidSignature { sender: 0 })
        ));
        let mut bad_version = opened;
        bad_version.version = 1;
        assert!(matches!(
            bad_version.verify(&peers),
            Err(NetError::InvalidEnvelopeVersion(1))
        ));
        let other = PeerKeySet::from_public_keys(&[
            keys[0].verification_key,
            keys[1].verification_key,
            keys[3].verification_key,
            keys[2].verification_key,
        ])
        .unwrap();
        assert!(open_validator_frame(&other, &frame).is_err());
    }

    #[test]
    fn anonymous_submission_edge_forwards_only_verified_raw_transaction() {
        let state = state();
        let tx = tx(&state);
        let raw = tx.encode();
        let framed = SubmissionFrame::new(raw.clone()).unwrap().encode().unwrap();
        assert_eq!(framed.len() - LENGTH_PREFIX_BYTES, raw.len());
        // No sender, IP, peer identity or validator signature is present.
        assert_eq!(SubmissionFrame::decode(&framed).unwrap().transaction, raw);
        let mut mempool = Mempool::new(MempoolConfig::default());
        let endpoint = AnonymousSubmissionEndpoint;
        let Admission::Accepted { txid } = endpoint
            .submit(
                &mut mempool,
                &state,
                &AcceptAll,
                RateKey::anonymous(),
                0,
                &framed,
            )
            .unwrap()
        else {
            panic!("expected acceptance")
        };
        assert_eq!(txid, tx.txid());
        assert!(mempool.is_accepted(&txid));

        // An invalid proof is never accepted or forwardable.
        let mut bad_proof = tx.clone();
        bad_proof.proof = vec![0xCD; CANONICAL_PROOF_BYTES];
        let bad_raw = bad_proof.encode();
        let bad_frame = SubmissionFrame::new(bad_raw).unwrap().encode().unwrap();
        struct Reject;
        impl ProofVerifier for Reject {
            fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), ProofVerifyError> {
                Err(ProofVerifyError::Rejected)
            }
        }
        let mut mempool = Mempool::new(MempoolConfig::default());
        assert_eq!(
            endpoint.submit(
                &mut mempool,
                &state,
                &Reject,
                RateKey::anonymous(),
                0,
                &bad_frame
            ),
            Err(NetError::Mempool(MempoolError::ProofRejected(
                ProofVerifyError::Rejected
            )))
        );
        assert_eq!(mempool.accepted_count(), 0);
        assert!(mempool.is_empty());
    }

    #[test]
    fn anonymous_submission_rejects_oversize_and_malformed_frames_before_verification() {
        let mut mempool = Mempool::new(MempoolConfig::default());
        let state = state();
        let endpoint = AnonymousSubmissionEndpoint;
        let huge = vec![1u8; MAX_SUBMISSION_PAYLOAD_BYTES + 1];
        assert!(matches!(
            SubmissionFrame::new(huge.clone()),
            Err(NetError::SubmissionTooLarge { .. })
        ));
        let mut framed = Vec::with_capacity(LENGTH_PREFIX_BYTES + huge.len());
        framed.extend_from_slice(&(huge.len() as u32).to_le_bytes());
        framed.extend_from_slice(&huge);
        assert!(matches!(
            endpoint.submit(
                &mut mempool,
                &state,
                &AcceptAll,
                RateKey::anonymous(),
                0,
                &framed
            ),
            Err(NetError::SubmissionTooLarge { .. })
        ));
        assert!(mempool.is_empty());
        assert!(matches!(
            endpoint.submit(
                &mut mempool,
                &state,
                &AcceptAll,
                RateKey::anonymous(),
                0,
                &[5, 0, 0, 0, 1]
            ),
            Err(NetError::IncompleteFrame)
        ));
    }
}
