//! 256-bit target helpers for Stratum share accounting.
//!
//! `gram_pow::U256Bytes` is a 32-byte *little-endian* integer. Comparisons and
//! display convert to big-endian order. Share hashing itself is always the
//! frozen `gram_pow::Header::pow_tag` (Argon2d); this module never reimplements
//! proof-of-work.

use std::cmp::Ordering;

use gram_pow::{target_is_valid, U256Bytes, MAX_TARGET};

/// Compare two little-endian 256-bit unsigned integers.
pub fn compare_le(left: &[u8; 32], right: &[u8; 32]) -> Ordering {
    for index in (0..32).rev() {
        match left[index].cmp(&right[index]) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// True iff the frozen PoW tag is at or below `target`.
pub fn meets_target(pow_tag: &[u8; 32], target: &U256Bytes) -> bool {
    compare_le(pow_tag, target) != Ordering::Greater
}

/// Little-endian 256-bit target to the conventional 64-character big-endian
/// hexadecimal display (most significant byte first).
pub fn target_hex(target: &U256Bytes) -> String {
    let mut out = String::with_capacity(64);
    for byte in target.iter().rev() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Hex of the raw little-endian wire encoding.
pub fn target_le_hex(target: &U256Bytes) -> String {
    let mut out = String::with_capacity(64);
    for byte in target.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A share target equal to `network_target * multiplier`, clamped to
/// `gram_pow::MAX_TARGET`. Zero or invalid inputs are rejected.
pub fn share_target(network_target: &U256Bytes, multiplier: u64) -> Option<U256Bytes> {
    if multiplier == 0 || !target_is_valid(network_target) {
        return None;
    }
    let mut out = [0u8; 32];
    let mut carry = 0u128;
    for index in 0..4 {
        let mut limb_bytes = [0u8; 8];
        limb_bytes.copy_from_slice(&network_target[index * 8..index * 8 + 8]);
        let limb = u64::from_le_bytes(limb_bytes) as u128;
        let product = limb
            .checked_mul(multiplier as u128)?
            .checked_add(carry)?;
        out[index * 8..index * 8 + 8].copy_from_slice(&((product as u64).to_le_bytes()));
        carry = product >> 64;
    }
    if carry != 0 || compare_le(&out, &MAX_TARGET) == Ordering::Greater {
        return Some(MAX_TARGET);
    }
    if !target_is_valid(&out) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(value: u64) -> U256Bytes {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&value.to_le_bytes());
        out
    }

    #[test]
    fn comparison_is_numeric_little_endian() {
        assert_eq!(compare_le(&le(1), &le(2)), Ordering::Less);
        assert_eq!(compare_le(&le(2), &le(2)), Ordering::Equal);
        assert_eq!(compare_le(&MAX_TARGET, &le(1)), Ordering::Greater);
    }

    #[test]
    fn share_target_multiplies_and_clamps() {
        assert_eq!(share_target(&le(3), 7), Some(le(21)));
        assert_eq!(share_target(&MAX_TARGET, 2), Some(MAX_TARGET));
        assert_eq!(share_target(&le(0), 2), None);
        assert_eq!(share_target(&le(3), 0), None);
    }
}
