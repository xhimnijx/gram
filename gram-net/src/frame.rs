//! Length-prefixed, counter-nonce AES-256-GCM frames for an established
//! GRAMNET1 session.
//!
//! Each directional half owns an independent 64-bit monotonic counter starting
//! at zero. Wire layout is `u32_le(ciphertext_len) || ciphertext || GCM tag(16)`.
//! The 96-bit nonce is `prefix XOR (0^32 || counter_be_u64)`; the AAD binds the
//! frame domain, direction, counter and plaintext length. Any authentication or
//! framing failure permanently closes that directional half (and the session),
//! so a tampered frame can never be followed by a successfully opened one.

use std::fmt;

use gram_crypto::{aes256_gcm_decrypt, aes256_gcm_encrypt, CryptoError};
use zeroize::{Zeroize, Zeroizing};

use crate::{crypto_error, NetError, DOMAIN_FRAME, MAX_P2P_FRAME_BYTES};

pub const FRAME_TAG_BYTES: usize = 16;

/// Unencrypted length-prefixed frame helper for tests and non-session control
/// plumbing. Session traffic must always use [`FrameSender`] / [`FrameReceiver`].
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, NetError> {
    if payload.is_empty() {
        return Err(NetError::EmptyFrame);
    }
    if payload.len() > MAX_P2P_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse a `u32` little-endian encrypted-wire frame prefix and enforce the
/// cap before the caller allocates a body. The prefix counts ciphertext plus
/// the 16-byte GCM tag, so its hard cap is `MAX_P2P_FRAME_BYTES + 16`; the
/// decrypted plaintext itself is capped at `MAX_P2P_FRAME_BYTES`. `bytes` may
/// be exactly the four prefix bytes.
pub fn decode_frame_prefix(bytes: &[u8]) -> Result<usize, NetError> {
    if bytes.len() < 4 {
        return Err(NetError::TruncatedFrame);
    }
    let declared = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if declared == 0 {
        return Err(NetError::EmptyFrame);
    }
    if declared > MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES {
        return Err(NetError::DeclaredFrameTooLarge {
            declared,
            max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES,
        });
    }
    Ok(declared)
}

fn frame_nonce(prefix: &[u8; 12], counter: u64) -> [u8; 12] {
    let mut nonce = *prefix;
    let be = counter.to_be_bytes();
    for (slot, byte) in nonce[4..].iter_mut().zip(be.iter()) {
        *slot ^= byte;
    }
    nonce
}

fn frame_aad(direction: u8, counter: u64, plaintext_len: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_FRAME.len() + 1 + 8 + 4);
    aad.extend_from_slice(DOMAIN_FRAME);
    aad.push(direction);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(&(plaintext_len as u32).to_le_bytes());
    aad
}

fn wire_len_plaintext(declared: usize) -> Result<usize, NetError> {
    if declared == 0 {
        return Err(NetError::EmptyFrame);
    }
    if declared > MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES {
        return Err(NetError::DeclaredFrameTooLarge {
            declared,
            max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES,
        });
    }
    if declared < FRAME_TAG_BYTES + 1 {
        return Err(NetError::TruncatedFrame);
    }
    Ok(declared - FRAME_TAG_BYTES)
}

/// One directional send half. It can seal at most `u64::MAX` frames (counter
/// values 0..=u64::MAX-1); an attempted next frame is refused and the half is
/// closed rather than reusing a nonce.
pub struct FrameSender {
    key: Zeroizing<[u8; 32]>,
    nonce_prefix: [u8; 12],
    direction: u8,
    counter: u64,
    closed: bool,
}

impl fmt::Debug for FrameSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameSender")
            .field("direction", &self.direction)
            .field("counter", &self.counter)
            .field("closed", &self.closed)
            .finish()
    }
}

impl FrameSender {
    pub fn new(direction: u8, key: [u8; 32], nonce_prefix: [u8; 12]) -> Self {
        Self {
            key: Zeroizing::new(key),
            nonce_prefix,
            direction,
            counter: 0,
            closed: false,
        }
    }

    pub fn direction(&self) -> u8 {
        self.direction
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Encrypt one non-empty plaintext and return the complete length-prefixed
    /// wire frame. The cap is checked before any ciphertext allocation.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NetError> {
        if self.closed {
            return Err(NetError::SessionClosed);
        }
        if plaintext.is_empty() {
            self.closed = true;
            return Err(NetError::EmptyFrame);
        }
        if plaintext.len() > MAX_P2P_FRAME_BYTES {
            self.closed = true;
            return Err(NetError::FrameTooLarge {
                actual: plaintext.len(),
                max: MAX_P2P_FRAME_BYTES,
            });
        }
        let next_counter = match self.counter.checked_add(1) {
            Some(next) => next,
            None => {
                self.closed = true;
                return Err(NetError::CounterOverflow);
            }
        };
        let ciphertext_len = plaintext.len() + FRAME_TAG_BYTES;
        let nonce = frame_nonce(&self.nonce_prefix, self.counter);
        let aad = frame_aad(self.direction, self.counter, plaintext.len());
        let ciphertext = match aes256_gcm_encrypt(&self.key, &nonce, plaintext, &aad) {
            Ok(value) => value,
            Err(error) => {
                self.closed = true;
                return Err(match error {
                    CryptoError::Authentication => NetError::Authentication,
                    other => crypto_error(other),
                });
            }
        };
        if ciphertext.len() != ciphertext_len {
            self.closed = true;
            return Err(NetError::Crypto("unexpected AES-GCM output length".into()));
        }
        let mut wire = Vec::with_capacity(4 + ciphertext_len);
        wire.extend_from_slice(&(ciphertext_len as u32).to_le_bytes());
        wire.extend_from_slice(&ciphertext);
        self.counter = next_counter;
        Ok(wire)
    }

    /// Mark this half closed without attempting another frame.
    pub fn close(&mut self) {
        self.closed = true;
        self.key.zeroize();
    }
}

/// One directional receive half. Frames must arrive in exact counter order;
/// reordering, replay, bit flips, wrong direction and malformed lengths fail
/// closed and can never be retried.
pub struct FrameReceiver {
    key: Zeroizing<[u8; 32]>,
    nonce_prefix: [u8; 12],
    direction: u8,
    counter: u64,
    closed: bool,
}

impl fmt::Debug for FrameReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameReceiver")
            .field("direction", &self.direction)
            .field("counter", &self.counter)
            .field("closed", &self.closed)
            .finish()
    }
}

impl FrameReceiver {
    pub fn new(direction: u8, key: [u8; 32], nonce_prefix: [u8; 12]) -> Self {
        Self {
            key: Zeroizing::new(key),
            nonce_prefix,
            direction,
            counter: 0,
            closed: false,
        }
    }

    pub fn direction(&self) -> u8 {
        self.direction
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Validate and open one complete wire frame. Lengths are validated before
    /// the AES-GCM plaintext allocation; any failure closes this half.
    pub fn open(&mut self, wire: &[u8]) -> Result<Vec<u8>, NetError> {
        if self.closed {
            return Err(NetError::SessionClosed);
        }
        if wire.len() < 4 {
            self.closed = true;
            return Err(NetError::TruncatedFrame);
        }
        let declared = match decode_frame_prefix(wire) {
            Ok(value) => value,
            Err(error) => {
                self.closed = true;
                return Err(error);
            }
        };
        if declared > MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES {
            self.closed = true;
            return Err(NetError::DeclaredFrameTooLarge {
                declared,
                max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES,
            });
        }
        if wire.len() != 4 + declared {
            self.closed = true;
            return Err(NetError::FrameLengthMismatch {
                declared,
                actual: wire.len().saturating_sub(4),
            });
        }
        let plaintext_len = match wire_len_plaintext(declared) {
            Ok(value) => value,
            Err(error) => {
                self.closed = true;
                return Err(error);
            }
        };
        let next_counter = match self.counter.checked_add(1) {
            Some(next) => next,
            None => {
                self.closed = true;
                return Err(NetError::CounterOverflow);
            }
        };
        let nonce = frame_nonce(&self.nonce_prefix, self.counter);
        let aad = frame_aad(self.direction, self.counter, plaintext_len);
        let plaintext = match aes256_gcm_decrypt(&self.key, &nonce, &wire[4..], &aad) {
            Ok(value) => value,
            Err(error) => {
                self.closed = true;
                return Err(match error {
                    CryptoError::Authentication => NetError::Authentication,
                    other => crypto_error(other),
                });
            }
        };
        if plaintext.len() != plaintext_len {
            self.closed = true;
            return Err(NetError::Crypto("unexpected AES-GCM plaintext length".into()));
        }
        self.counter = next_counter;
        Ok(plaintext)
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.key.zeroize();
    }
}

/// Paired directional frame halves for a confirmed handshake. Call [`split`]
/// before moving the two halves to separate reader/writer threads.
///
/// [`split`]: SecureSession::split
pub struct SecureSession {
    sender: FrameSender,
    receiver: FrameReceiver,
}

impl fmt::Debug for SecureSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureSession")
            .field("sender", &self.sender)
            .field("receiver", &self.receiver)
            .finish()
    }
}

impl SecureSession {
    /// `send_direction` is 0 for initiator->responder and 1 for
    /// responder->initiator; the receive direction is always the opposite.
    pub(crate) fn new(
        send_direction: u8,
        send_key: [u8; 32],
        send_prefix: [u8; 12],
        recv_key: [u8; 32],
        recv_prefix: [u8; 12],
    ) -> Self {
        let recv_direction = send_direction ^ 1;
        Self {
            sender: FrameSender::new(send_direction, send_key, send_prefix),
            receiver: FrameReceiver::new(recv_direction, recv_key, recv_prefix),
        }
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NetError> {
        self.sender.seal(plaintext)
    }

    pub fn open_frame(&mut self, wire: &[u8]) -> Result<Vec<u8>, NetError> {
        self.receiver.open(wire)
    }

    pub fn sender(&self) -> &FrameSender {
        &self.sender
    }

    pub fn receiver(&self) -> &FrameReceiver {
        &self.receiver
    }

    pub fn split(self) -> (FrameSender, FrameReceiver) {
        (self.sender, self.receiver)
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed() || self.receiver.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (FrameSender, FrameReceiver, FrameSender, FrameReceiver) {
        let key_i2r = [0x11u8; 32];
        let key_r2i = [0x22u8; 32];
        let prefix_i2r = [0x33u8; 12];
        let prefix_r2i = [0x44u8; 12];
        (
            FrameSender::new(0, key_i2r, prefix_i2r),
            FrameReceiver::new(0, key_i2r, prefix_i2r),
            FrameSender::new(1, key_r2i, prefix_r2i),
            FrameReceiver::new(1, key_r2i, prefix_r2i),
        )
    }

    #[test]
    fn frame_roundtrip_and_tag_tamper_closes() {
        let (mut send, mut recv, _, _) = pair();
        let first = send.seal(b"hello gram-net").unwrap();
        assert_eq!(recv.open(&first).unwrap(), b"hello gram-net");
        assert_eq!(send.counter(), 1);
        assert_eq!(recv.counter(), 1);

        let mut tampered = send.seal(b"second").unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert_eq!(recv.open(&tampered), Err(NetError::Authentication));
        assert!(recv.is_closed());
        assert_eq!(recv.open(&send.seal(b"third").unwrap()), Err(NetError::SessionClosed));
    }

    #[test]
    fn nonce_guard_rejects_replay_and_overflow() {
        let (mut send, mut recv, _, _) = pair();
        let first = send.seal(b"one").unwrap();
        let second = send.seal(b"two").unwrap();
        assert_eq!(recv.open(&first).unwrap(), b"one");
        assert_eq!(recv.open(&second).unwrap(), b"two");
        // Replaying an old ciphertext under the next counter is not accepted.
        assert_eq!(recv.open(&first), Err(NetError::Authentication));
        assert!(recv.is_closed());

        // Nonce overflow is refused before encryption and closes the sender.
        let (mut send, _recv, _, _) = pair();
        send.counter = u64::MAX;
        assert_eq!(send.seal(b"overflow"), Err(NetError::CounterOverflow));
        assert!(send.is_closed());
        assert_eq!(send.seal(b"again"), Err(NetError::SessionClosed));
    }

    #[test]
    fn oversize_length_is_rejected_before_allocation() {
        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&(u32::MAX).to_le_bytes());
        assert_eq!(
            decode_frame_prefix(&prefix),
            Err(NetError::DeclaredFrameTooLarge {
                declared: u32::MAX as usize,
                max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES
            })
        );
        let (_, mut recv, _, _) = pair();
        assert_eq!(
            recv.open(&prefix),
            Err(NetError::DeclaredFrameTooLarge {
                declared: u32::MAX as usize,
                max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES
            })
        );
        assert!(recv.is_closed());
    }

    #[test]
    fn exact_max_plaintext_plus_tag_wire_roundtrip() {
        let (mut send, mut recv, _, _) = pair();
        let plaintext = vec![0x5a; MAX_P2P_FRAME_BYTES];
        let wire = send.seal(&plaintext).unwrap();
        assert_eq!(wire.len(), 4 + MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES);
        assert_eq!(recv.open(&wire).unwrap(), plaintext);

        // One byte over the plaintext cap is refused before encryption and
        // cannot be represented by a valid frame.
        let (mut send, mut recv, _, _) = pair();
        let too_big = vec![0u8; MAX_P2P_FRAME_BYTES + 1];
        assert_eq!(
            send.seal(&too_big),
            Err(NetError::FrameTooLarge {
                actual: MAX_P2P_FRAME_BYTES + 1,
                max: MAX_P2P_FRAME_BYTES
            })
        );
        assert!(send.is_closed());
        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&((MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES + 1) as u32).to_le_bytes());
        assert_eq!(
            recv.open(&prefix),
            Err(NetError::DeclaredFrameTooLarge {
                declared: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES + 1,
                max: MAX_P2P_FRAME_BYTES + FRAME_TAG_BYTES
            })
        );
        assert!(recv.is_closed());
    }

    #[test]
    fn wrong_direction_fails_authentication() {
        let (mut send_i2r, _, _, mut recv_r2i) = pair();
        let frame = send_i2r.seal(b"direction").unwrap();
        assert_eq!(recv_r2i.open(&frame), Err(NetError::Authentication));
        assert!(recv_r2i.is_closed());
    }
}
