//! Hash backends.
//!
//! A backend only evaluates the frozen Gram Argon2d profile for one candidate
//! header. Everything consensus-critical (target validation, nonce layout,
//! host-side cross-check, share/block classification) stays in this crate's
//! engine and always goes through frozen `gram-pow`.

use gram_pow::{argon2d_profile, HEADER_LEN};
use gram_types::Hash;

use crate::error::MinerError;

/// A source of Argon2d tags.
///
/// Implementations must be `Send + Sync` because the engine may call one
/// backend concurrently from several worker threads. The engine never trusts
/// a backend's tag for a share: every candidate is re-hashed with frozen
/// [`gram_pow::argon2d_profile`] on the host before it is emitted.
pub trait MinerBackend: Send + Sync {
    /// Short stable label for logs and status output (for example
    /// `"cpu-argon2d"` or `"wgpu-argon2d"`).
    fn name(&self) -> &'static str;

    /// Compute the frozen Gram Argon2d tag for `header`.
    ///
    /// `header` is the canonical 316-byte header (nonce already applied) and
    /// `g` is its chain id. The profile is Argon2d v1.3, m_cost = 8192 KiB,
    /// t_cost = 1, p_cost = 1, 32-byte output, salt/ad derived from `g` via
    /// `gram_pow::pow_salt` / `gram_pow::pow_ad`.
    fn pow_tag(&self, header: &[u8; HEADER_LEN], g: &Hash) -> Result<[u8; 32], MinerError>;

    /// Optional concurrency cap suggested by the backend. CPU returns `None`
    /// (the operator decides); a single-device GPU backend returns `Some(1)`.
    fn recommended_threads(&self) -> Option<usize> {
        None
    }
}

/// The open-source CPU backend: a direct call into frozen
/// [`gram_pow::argon2d_profile`].
///
/// `gram-pow` owns the Argon2d scratch allocation (one 8 MiB block buffer per
/// call). The engine reuses one 316-byte header buffer per worker and writes
/// the nonce in place, so no `Header`/`Vec` clones happen per attempt in this
/// crate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuBackend;

impl MinerBackend for CpuBackend {
    fn name(&self) -> &'static str {
        "cpu-argon2d"
    }

    fn pow_tag(&self, header: &[u8; HEADER_LEN], g: &Hash) -> Result<[u8; 32], MinerError> {
        Ok(argon2d_profile(header, g)?)
    }
}

/// Host-side frozen reference evaluation used to cross-check every candidate
/// a backend reports (frozen `gram-pow`, never a backend implementation).
pub fn frozen_pow_tag(
    header: &[u8; HEADER_LEN],
    g: &Hash,
) -> Result<[u8; 32], MinerError> {
    Ok(argon2d_profile(header, g)?)
}

/// True when `tag` (little-endian 256-bit) is at or below `target`.
///
/// Delegates to `gram-rpc`'s frozen target arithmetic so solo, Stratum and the
/// server all agree byte-for-byte.
pub fn tag_meets_target(tag: &[u8; 32], target: &gram_pow::U256Bytes) -> bool {
    gram_rpc::target::meets_target(tag, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::{Header, MAX_TARGET};

    #[test]
    fn cpu_backend_matches_frozen_gram_pow() {
        let g = [0x67u8; 64];
        let header = Header::new(
            g,
            1,
            [0u8; 64],
            1_800_000_000,
            MAX_TARGET,
            [2u8; 64],
            [3u8; 64],
        )
        .encode();
        let backend = CpuBackend;
        let from_backend = backend.pow_tag(&header, &g).unwrap();
        let frozen = argon2d_profile(&header, &g).unwrap();
        assert_eq!(from_backend, frozen);
        assert_eq!(frozen_pow_tag(&header, &g).unwrap(), frozen);
        // MAX_TARGET is 2^244-1 (not 2^256-1), so a random tag only meets it
        // with probability 2^-12. Compare our helper with frozen `meets_pow`
        // instead of assuming this particular tag wins.
        let parsed = Header::decode(&header).unwrap();
        assert_eq!(
            tag_meets_target(&frozen, &MAX_TARGET),
            parsed.meets_pow().unwrap()
        );
        assert_eq!(
            tag_meets_target(&frozen, &parsed.target),
            parsed.meets_pow().unwrap()
        );
        assert_eq!(CpuBackend.name(), "cpu-argon2d");
        assert!(CpuBackend.recommended_threads().is_none());
    }
}
