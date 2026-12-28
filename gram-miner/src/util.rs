//! Small crate-internal helpers (hex, interruptible sleep).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::MinerError;

/// Decode a hex string that must be exactly `N` bytes.
pub(crate) fn decode_hex_fixed<const N: usize>(
    text: &str,
    what: &str,
) -> Result<[u8; N], MinerError> {
    let bytes = hex::decode(text)
        .map_err(|_| MinerError::protocol(format!("{what}: invalid hexadecimal text")))?;
    if bytes.len() != N {
        return Err(MinerError::protocol(format!(
            "{what}: expected {N} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Sleep in small slices, returning `true` if `stop` was observed set.
pub fn sleep_interruptible(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::Acquire) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let slice = (deadline - now).min(Duration::from_millis(50));
        std::thread::sleep(slice);
    }
}
