//! Mining job / share types shared by the solo and Stratum front ends.
//!
//! The only mutable header field is the little-endian `u64` nonce at byte
//! offset [`NONCE_OFFSET`] (180). Every job carries the frozen `pool_v1`
//! 316-byte header, the chain id embedded in that header, and both the
//! network and (easier) share target as little-endian 256-bit integers.

use gram_pow::{target_is_valid, Header, U256Bytes, HEADER_LEN};
use gram_types::Hash;

use crate::error::MinerError;

/// Byte offset of the `u64` little-endian nonce inside the canonical header.
pub const NONCE_OFFSET: usize = 180;

const _: () = assert!(NONCE_OFFSET == gram_rpc::wire::HEADER_NONCE_OFFSET);
const _: () = assert!(HEADER_LEN == gram_rpc::wire::HEADER_LENGTH);

/// A fully validated unit of mining work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningJob {
    /// Stable identifier. Solo jobs use a `solo-...` string; Stratum jobs use
    /// the pool-issued `job_id` verbatim.
    pub id: String,
    /// Canonical 316-byte header with the nonce field at its template value.
    pub header: [u8; HEADER_LEN],
    /// Chain id `g` embedded in the header (salt/AD are derived from it).
    pub g: Hash,
    /// Target a share must meet to be submitted.
    pub share_target: U256Bytes,
    /// Target a block must meet to be a network block.
    pub network_target: U256Bytes,
    /// Block height encoded in the header.
    pub height: u64,
    /// Unix expiry (seconds) advertised by the pool, if any.
    pub expires_at: Option<u64>,
}

impl MiningJob {
    /// Validate and construct a job.
    ///
    /// The network target must equal the header's own target, the header must
    /// decode under the frozen codec, and both targets must be valid.
    pub fn new(
        id: impl Into<String>,
        header: [u8; HEADER_LEN],
        share_target: U256Bytes,
        network_target: U256Bytes,
        expires_at: Option<u64>,
    ) -> Result<Self, MinerError> {
        let id = id.into();
        if id.is_empty() || id.len() > 128 {
            return Err(MinerError::protocol("job_id must be 1..=128 bytes"));
        }
        let decoded = Header::decode(&header)?;
        if decoded.target != network_target {
            return Err(MinerError::protocol(
                "network target does not match the header target",
            ));
        }
        if !target_is_valid(&share_target) {
            return Err(MinerError::protocol("invalid share target"));
        }
        if !target_is_valid(&network_target) {
            return Err(MinerError::protocol("invalid network target"));
        }
        let height = decoded.height;
        let g = decoded.g;
        Ok(Self {
            id,
            header,
            g,
            share_target,
            network_target,
            height,
            expires_at,
        })
    }

    /// Validate an existing job again (cheap; used after deserialization).
    pub fn validate(&self) -> Result<(), MinerError> {
        let rebuilt = Self::new(
            self.id.clone(),
            self.header,
            self.share_target,
            self.network_target,
            self.expires_at,
        )?;
        if rebuilt.height != self.height || rebuilt.g != self.g {
            return Err(MinerError::protocol("job height/chain id mismatch"));
        }
        Ok(())
    }

    /// Return the canonical header with `nonce` written at [`NONCE_OFFSET`].
    pub fn header_for_nonce(&self, nonce: u64) -> [u8; HEADER_LEN] {
        let mut header = self.header;
        header[NONCE_OFFSET..NONCE_OFFSET + 8].copy_from_slice(&nonce.to_le_bytes());
        header
    }

    /// The `u64` nonce currently embedded in the template header.
    pub fn template_nonce(&self) -> u64 {
        u64::from_le_bytes(
            self.header[NONCE_OFFSET..NONCE_OFFSET + 8]
                .try_into()
                .expect("nonce slice has eight bytes"),
        )
    }
}

/// A candidate share found and cross-checked by the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundShare {
    /// Identifier of the job the share belongs to.
    pub job_id: String,
    /// Nonce that produced the share.
    pub nonce: u64,
    /// Frozen Argon2d tag, already cross-checked on the host.
    pub pow_tag: [u8; 32],
    /// True when the tag meets the job's network target.
    pub network_target_met: bool,
    /// True when the tag meets the job's share target.
    pub share_target_met: bool,
    /// Canonical 316-byte header with this nonce applied.
    pub header: [u8; HEADER_LEN],
}

impl FoundShare {
    /// True if this candidate is a valid network block.
    pub fn is_block(&self) -> bool {
        self.network_target_met
    }
}

/// Events emitted by the mining engine for one job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MinerEvent {
    /// A share candidate that passed the host-side frozen cross-check.
    Share(FoundShare),
    /// The whole `u64` nonce range (minus the reserved sentinel `u64::MAX`)
    /// has been claimed; a fresh job/template is required.
    Exhausted {
        /// Job whose nonce space was exhausted.
        job_id: String,
    },
    /// A worker failed (backend error or frozen cross-check disagreement).
    /// The job is cancelled after the first failure.
    Failed {
        /// Job that failed.
        job_id: String,
        /// Human-readable reason.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::{Header, MAX_TARGET};

    fn g() -> Hash {
        [0x67u8; 64]
    }

    fn job() -> MiningJob {
        let header = Header::new(
            g(),
            7,
            [0x11u8; 64],
            1_800_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            [0x33u8; 64],
        );
        MiningJob::new(
            "job-7",
            header.encode(),
            MAX_TARGET,
            MAX_TARGET,
            Some(1_900_000_000),
        )
        .expect("valid job")
    }

    #[test]
    fn nonce_patching_matches_the_frozen_header_codec() {
        let job = job();
        let patched = job.header_for_nonce(0x0102_0304_0506_0708);
        assert_eq!(
            &patched[NONCE_OFFSET..NONCE_OFFSET + 8],
            &0x0102_0304_0506_0708u64.to_le_bytes()
        );
        let decoded = Header::decode(&patched).unwrap();
        assert_eq!(decoded.nonce, 0x0102_0304_0506_0708);
        assert_eq!(decoded.height, 7);
        assert_eq!(decoded.g, g());
        // Everything except the nonce stays byte-identical.
        for (index, (left, right)) in job.header.iter().zip(patched.iter()).enumerate() {
            if !(NONCE_OFFSET..NONCE_OFFSET + 8).contains(&index) {
                assert_eq!(left, right);
            }
        }
    }

    #[test]
    fn rejects_mismatched_or_invalid_targets() {
        let header = Header::new(
            g(),
            7,
            [0x11u8; 64],
            1_800_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            [0x33u8; 64],
        )
        .encode();
        let mut wrong = MAX_TARGET;
        wrong[0] ^= 1;
        assert!(MiningJob::new("j", header, MAX_TARGET, wrong, None).is_err());
        assert!(MiningJob::new("j", header, [0u8; 32], MAX_TARGET, None).is_err());
        assert!(MiningJob::new("", header, MAX_TARGET, MAX_TARGET, None).is_err());
    }

    #[test]
    fn rejects_truncated_header() {
        let job = job();
        let mut truncated = [0u8; HEADER_LEN];
        truncated.copy_from_slice(&job.header);
        assert!(Header::decode(&truncated[..HEADER_LEN - 1]).is_err());
    }
}
