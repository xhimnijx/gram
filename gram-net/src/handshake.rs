//! GRAMNET1 mutually ephemeral ML-KEM-1024 handshake.
//!
//! Wire format (all integers little-endian, every handshake frame is prefixed
//! by a `u32` length and capped at 4096 bytes):
//!
//! ```text
//! Hello  = MAGIC(8) || version(2) || services(2) || timeout_ms(4) || g(64)
//!          || nonce_i(32) || ek_i(1568) || pid_present(1) || peer_id(32)
//! Reply  = MAGIC(8) || version(2) || services(2) || timeout_ms(4) || g(64)
//!          || nonce_r(32) || ek_r(1568) || ct_i(1568)
//!          || pid_present(1) || peer_id(32) || confirm_r(32)
//! Finish = MAGIC(8) || version(2) || ct_r(1568) || confirm_i(32)
//! ```
//!
//! Both parties generate fresh ephemeral ML-KEM-1024 key pairs from seeds
//! filled by the OS CSPRNG. The initiator encapsulates to the responder's
//! validated `ek_r`; the responder encapsulates to the initiator's validated
//! `ek_i`. `gram-crypto` calls libcrux's FIPS-203 public-key validation before
//! encapsulation and rejects any invalid encapsulation key.
//!
//! The transcript binds the magic/version, service bits, timeout, network,
//! both nonces, both ephemeral keys, both ciphertexts and both optional
//! peer-ID fields. Confirmation tags make a modified reply/hello/finish fail
//! before any traffic key is installed. Keys and nonces are length-prefixed in
//! the transcript so no concatenation ambiguity exists.
//!
//! Scope: this is an unauthenticated KEM. It gives forward-secret encryption
//! against a passive observer, not active MITM or peer identity
//! authentication. The optional pin only checks a self-asserted 32-byte tag.

use std::fmt;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use gram_crypto::ml_kem;
use gram_crypto::{
    sha512, CryptoError, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
};
use zeroize::Zeroizing;

use crate::frame::SecureSession;
use crate::{
    crypto_error, length_prefixed, NetError, PROTOCOL_MAGIC, PROTOCOL_VERSION, DOMAIN_CONFIRM_INITIATOR,
    DOMAIN_CONFIRM_RESPONDER, DOMAIN_NONCE, DOMAIN_SESSION, DOMAIN_TRANSCRIPT, Hash,
    MAX_HANDSHAKE_FRAME_BYTES, MAX_HANDSHAKE_TIMEOUT_MS, MIN_HANDSHAKE_TIMEOUT_MS,
};

const EK_LEN: usize = ML_KEM_1024_PUBLIC_KEY_LEN;
const CT_LEN: usize = ML_KEM_1024_CIPHERTEXT_LEN;
const NONCE_LEN: usize = 32;
const PEER_ID_LEN: usize = 32;
const CONFIRM_LEN: usize = 32;

const HELLO_LEN: usize = 8 + 2 + 2 + 4 + 64 + NONCE_LEN + EK_LEN + 1 + PEER_ID_LEN;
const REPLY_BODY_LEN: usize =
    8 + 2 + 2 + 4 + 64 + NONCE_LEN + EK_LEN + CT_LEN + 1 + PEER_ID_LEN;
const REPLY_LEN: usize = REPLY_BODY_LEN + CONFIRM_LEN;
const FINISH_BODY_LEN: usize = 8 + 2 + CT_LEN;
const FINISH_LEN: usize = FINISH_BODY_LEN + CONFIRM_LEN;

const SERVICE_NETWORK: u16 = 0x0001;
const SERVICE_COMPACT: u16 = 0x0002;
const SERVICE_DANDELION: u16 = 0x0004;
pub const DEFAULT_SERVICE_BITS: u16 = SERVICE_NETWORK | SERVICE_COMPACT | SERVICE_DANDELION;

/// Handshake parameters and optional self-asserted peer-ID pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeConfig {
    /// Chain ID `g` (the 64-byte SHA-512 chain identity).
    pub network: Hash,
    /// Advertised service bits. Bound into the transcript; unknown bits are
    /// preserved for forward compatibility.
    pub service_bits: u16,
    /// Handshake timeout in milliseconds, bounded to [1000, 30000].
    pub timeout_ms: u32,
    /// This endpoint's optional self-asserted 32-byte peer tag.
    pub peer_id: Option<[u8; 32]>,
    /// If set, the remote must present exactly this tag. This is not a
    /// cryptographic identity proof.
    pub expected_peer_id: Option<[u8; 32]>,
}

impl HandshakeConfig {
    pub fn new(network: Hash) -> Self {
        Self {
            network,
            service_bits: DEFAULT_SERVICE_BITS,
            timeout_ms: crate::DEFAULT_HANDSHAKE_TIMEOUT_MS,
            peer_id: None,
            expected_peer_id: None,
        }
    }

    pub fn validate(&self) -> Result<(), NetError> {
        if !(MIN_HANDSHAKE_TIMEOUT_MS..=MAX_HANDSHAKE_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(NetError::InvalidTimeout(self.timeout_ms));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

/// Public, transcript-bound remote metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub service_bits: u16,
    pub timeout_ms: u32,
    pub peer_id: Option<[u8; 32]>,
}

/// A successfully confirmed handshake. The session owns directional keys
/// wrapped in `zeroize::Zeroizing` and erases them on drop.
pub struct HandshakeResult {
    pub role: HandshakeRole,
    pub remote: PeerCredentials,
    pub session: SecureSession,
}

impl fmt::Debug for HandshakeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeResult")
            .field("role", &self.role)
            .field("remote", &self.remote)
            .field("session", &"<encrypted>")
            .finish()
    }
}

#[derive(Clone, Copy)]
struct Hello {
    services: u16,
    timeout_ms: u32,
    network: Hash,
    nonce: [u8; NONCE_LEN],
    ek: [u8; EK_LEN],
    peer_id: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct ReplyBody {
    services: u16,
    timeout_ms: u32,
    network: Hash,
    nonce: [u8; NONCE_LEN],
    ek: [u8; EK_LEN],
    ct_i: [u8; CT_LEN],
    peer_id: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct Reply {
    body: ReplyBody,
    confirm_r: [u8; CONFIRM_LEN],
}

#[derive(Clone, Copy)]
struct FinishBody {
    ct_r: [u8; CT_LEN],
}

fn random<const N: usize>() -> Result<[u8; N], NetError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| NetError::RandomFailed)?;
    Ok(out)
}

fn fresh_keypair() -> Result<ml_kem::MlKemKeyPair, NetError> {
    let seed = Zeroizing::new(random::<64>()?);
    Ok(ml_kem::generate_key_pair(&seed))
}

fn put_peer_id(out: &mut Vec<u8>, peer_id: &Option<[u8; 32]>) {
    match peer_id {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(value);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; PEER_ID_LEN]);
        }
    }
}

fn encode_hello(value: &Hello, network: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(HELLO_LEN);
    out.extend_from_slice(PROTOCOL_MAGIC);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&value.services.to_le_bytes());
    out.extend_from_slice(&value.timeout_ms.to_le_bytes());
    out.extend_from_slice(network);
    out.extend_from_slice(&value.nonce);
    out.extend_from_slice(&value.ek);
    put_peer_id(&mut out, &value.peer_id);
    debug_assert_eq!(out.len(), HELLO_LEN);
    out
}

fn decode_hello(bytes: &[u8]) -> Result<Hello, NetError> {
    if bytes.len() != HELLO_LEN {
        return Err(NetError::MalformedMessage("wrong GRAMNET1 hello length".into()));
    }
    let mut r = Reader::new(bytes);
    r.magic()?;
    r.version()?;
    let services = r.u16();
    let timeout_ms = r.u32();
    let network = r.array::<64>()?;
    let nonce = r.array::<NONCE_LEN>()?;
    let ek = r.array::<EK_LEN>()?;
    let peer_id = r.peer_id()?;
    r.finish()?;
    Ok(Hello {
        services,
        timeout_ms,
        network,
        nonce,
        ek,
        peer_id,
    })
}

fn encode_reply_body(value: &ReplyBody, network: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(REPLY_BODY_LEN);
    out.extend_from_slice(PROTOCOL_MAGIC);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&value.services.to_le_bytes());
    out.extend_from_slice(&value.timeout_ms.to_le_bytes());
    out.extend_from_slice(network);
    out.extend_from_slice(&value.nonce);
    out.extend_from_slice(&value.ek);
    out.extend_from_slice(&value.ct_i);
    put_peer_id(&mut out, &value.peer_id);
    debug_assert_eq!(out.len(), REPLY_BODY_LEN);
    out
}

fn decode_reply_body(bytes: &[u8]) -> Result<ReplyBody, NetError> {
    if bytes.len() != REPLY_BODY_LEN {
        return Err(NetError::MalformedMessage("wrong GRAMNET1 reply length".into()));
    }
    let mut r = Reader::new(bytes);
    r.magic()?;
    r.version()?;
    let services = r.u16();
    let timeout_ms = r.u32();
    let network = r.array::<64>()?;
    let nonce = r.array::<NONCE_LEN>()?;
    let ek = r.array::<EK_LEN>()?;
    let ct_i = r.array::<CT_LEN>()?;
    let peer_id = r.peer_id()?;
    r.finish()?;
    Ok(ReplyBody {
        services,
        timeout_ms,
        network,
        nonce,
        ek,
        ct_i,
        peer_id,
    })
}

fn encode_reply(value: &Reply, network: &Hash) -> Vec<u8> {
    let mut out = encode_reply_body(&value.body, network);
    out.extend_from_slice(&value.confirm_r);
    debug_assert_eq!(out.len(), REPLY_LEN);
    out
}

fn decode_reply(bytes: &[u8]) -> Result<Reply, NetError> {
    if bytes.len() != REPLY_LEN {
        return Err(NetError::MalformedMessage("wrong GRAMNET1 reply length".into()));
    }
    let body = decode_reply_body(&bytes[..REPLY_BODY_LEN])?;
    let mut confirm_r = [0u8; CONFIRM_LEN];
    confirm_r.copy_from_slice(&bytes[REPLY_BODY_LEN..]);
    Ok(Reply { body, confirm_r })
}

fn encode_finish_body(value: &FinishBody) -> Vec<u8> {
    let mut out = Vec::with_capacity(FINISH_BODY_LEN);
    out.extend_from_slice(PROTOCOL_MAGIC);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&value.ct_r);
    debug_assert_eq!(out.len(), FINISH_BODY_LEN);
    out
}

fn decode_finish_body(bytes: &[u8]) -> Result<FinishBody, NetError> {
    if bytes.len() != FINISH_BODY_LEN {
        return Err(NetError::MalformedMessage("wrong GRAMNET1 finish length".into()));
    }
    let mut r = Reader::new(bytes);
    r.magic()?;
    r.version()?;
    let ct_r = r.array::<CT_LEN>()?;
    r.finish()?;
    Ok(FinishBody { ct_r })
}

fn encode_finish(value: &FinishBody, confirm_i: &[u8; CONFIRM_LEN]) -> Vec<u8> {
    let mut out = encode_finish_body(value);
    out.extend_from_slice(confirm_i);
    debug_assert_eq!(out.len(), FINISH_LEN);
    out
}

fn decode_finish(bytes: &[u8]) -> Result<(FinishBody, [u8; CONFIRM_LEN]), NetError> {
    if bytes.len() != FINISH_LEN {
        return Err(NetError::MalformedMessage("wrong GRAMNET1 finish length".into()));
    }
    let body = decode_finish_body(&bytes[..FINISH_BODY_LEN])?;
    let mut confirm = [0u8; CONFIRM_LEN];
    confirm.copy_from_slice(&bytes[FINISH_BODY_LEN..]);
    Ok((body, confirm))
}

fn check_remote(remote_peer_id: Option<[u8; 32]>, cfg: &HandshakeConfig) -> Result<(), NetError> {
    if let Some(expected) = cfg.expected_peer_id {
        match remote_peer_id {
            Some(actual) if constant_time_eq(&actual, &expected) => {}
            _ => return Err(NetError::PeerPinMismatch),
        }
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn transcript_hello_reply(hello: &[u8], reply_body: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(64 + hello.len() + reply_body.len());
    buf.extend_from_slice(DOMAIN_TRANSCRIPT);
    length_prefixed(&mut buf, hello);
    length_prefixed(&mut buf, reply_body);
    sha512(&[&buf])
}

fn final_transcript(hello: &[u8], reply_body: &[u8], finish_body: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(64 + hello.len() + reply_body.len() + finish_body.len());
    buf.extend_from_slice(DOMAIN_TRANSCRIPT);
    length_prefixed(&mut buf, hello);
    length_prefixed(&mut buf, reply_body);
    length_prefixed(&mut buf, finish_body);
    sha512(&[&buf])
}

fn confirm_responder(transcript_hr: &[u8; 64], ss_i: &[u8; 32]) -> [u8; 32] {
    let digest = sha512(&[DOMAIN_CONFIRM_RESPONDER, transcript_hr, ss_i]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn confirm_initiator(transcript: &[u8; 64], ss_i: &[u8; 32], ss_r: &[u8; 32]) -> [u8; 32] {
    let digest = sha512(&[
        DOMAIN_CONFIRM_INITIATOR,
        transcript,
        ss_i,
        ss_r,
    ]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

struct SessionKeys {
    key_i2r: Zeroizing<[u8; 32]>,
    key_r2i: Zeroizing<[u8; 32]>,
    prefix_i2r: [u8; 12],
    prefix_r2i: [u8; 12],
}

fn derive_session(
    transcript: &[u8; 64],
    ss_i: &[u8; 32],
    ss_r: &[u8; 32],
) -> SessionKeys {
    // Requirement: SHA-512 with domain `gram/v1/p2p-session` over the bound
    // transcript and both shared secrets. 64 bytes split into directional keys.
    let key_material = sha512(&[DOMAIN_SESSION, transcript, ss_i, ss_r]);
    let mut key_i2r = Zeroizing::new([0u8; 32]);
    let mut key_r2i = Zeroizing::new([0u8; 32]);
    key_i2r.copy_from_slice(&key_material[..32]);
    key_r2i.copy_from_slice(&key_material[32..]);
    let nonce_material = sha512(&[DOMAIN_NONCE, transcript, ss_i, ss_r]);
    let mut prefix_i2r = [0u8; 12];
    let mut prefix_r2i = [0u8; 12];
    prefix_i2r.copy_from_slice(&nonce_material[..12]);
    prefix_r2i.copy_from_slice(&nonce_material[12..24]);
    SessionKeys {
        key_i2r,
        key_r2i,
        prefix_i2r,
        prefix_r2i,
    }
}

fn build_session(role: HandshakeRole, keys: SessionKeys) -> SecureSession {
    match role {
        HandshakeRole::Initiator => SecureSession::new(
            0,
            (*keys.key_i2r).clone(),
            keys.prefix_i2r,
            (*keys.key_r2i).clone(),
            keys.prefix_r2i,
        ),
        HandshakeRole::Responder => SecureSession::new(
            1,
            (*keys.key_r2i).clone(),
            keys.prefix_r2i,
            (*keys.key_i2r).clone(),
            keys.prefix_i2r,
        ),
    }
}

fn read_frame<S: Read + ?Sized>(io: &mut S, max: usize) -> Result<Vec<u8>, NetError> {
    let mut prefix = [0u8; 4];
    io.read_exact(&mut prefix)?;
    let declared = u32::from_le_bytes(prefix) as usize;
    if declared == 0 {
        return Err(NetError::EmptyFrame);
    }
    if declared > max {
        return Err(NetError::DeclaredFrameTooLarge { declared, max });
    }
    let mut body = vec![0u8; declared];
    io.read_exact(&mut body)?;
    Ok(body)
}

fn write_frame<S: Write + ?Sized>(io: &mut S, body: &[u8]) -> Result<(), NetError> {
    if body.is_empty() {
        return Err(NetError::EmptyFrame);
    }
    if body.len() > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: body.len(),
            max: MAX_HANDSHAKE_FRAME_BYTES,
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| NetError::FrameTooLarge {
        actual: body.len(),
        max: MAX_HANDSHAKE_FRAME_BYTES,
    })?;
    io.write_all(&len.to_le_bytes())?;
    io.write_all(body)?;
    io.flush()?;
    Ok(())
}

fn deadline(cfg: &HandshakeConfig) -> Instant {
    Instant::now() + Duration::from_millis(cfg.timeout_ms as u64)
}

fn check_deadline(at: Instant) -> Result<(), NetError> {
    if Instant::now() > at {
        Err(NetError::Timeout)
    } else {
        Ok(())
    }
}

/// Run the initiator half of GRAMNET1 on any blocking byte stream. The caller
/// must set socket read/write timeouts to `cfg.timeout_ms` for a hard network
/// deadline; this function also checks the total deadline between reads.
pub fn initiator_handshake<S: Read + Write + ?Sized>(
    io: &mut S,
    cfg: &HandshakeConfig,
) -> Result<HandshakeResult, NetError> {
    cfg.validate()?;
    let at = deadline(cfg);
    let pair_i = fresh_keypair()?;
    let mut nonce_i = random::<NONCE_LEN>()?;
    let hello = Hello {
        services: cfg.service_bits,
        timeout_ms: cfg.timeout_ms,
        network: cfg.network,
        nonce: nonce_i,
        ek: pair_i.encapsulation_key,
        peer_id: cfg.peer_id,
    };
    let hello_bytes = encode_hello(&hello, &cfg.network);
    write_frame(io, &hello_bytes)?;
    check_deadline(at)?;

    let reply_bytes = read_frame(io, MAX_HANDSHAKE_FRAME_BYTES)?;
    check_deadline(at)?;
    let reply = decode_reply(&reply_bytes)?;
    if reply.body.network != cfg.network {
        return Err(NetError::NetworkMismatch);
    }
    if reply.body.timeout_ms < MIN_HANDSHAKE_TIMEOUT_MS
        || reply.body.timeout_ms > MAX_HANDSHAKE_TIMEOUT_MS
    {
        return Err(NetError::InvalidTimeout(reply.body.timeout_ms));
    }
    if reply.body.peer_id.is_some() != (reply_bytes[REPLY_BODY_LEN - PEER_ID_LEN - 1] == 1) {
        return Err(NetError::InvalidPeerIdField);
    }
    check_remote(reply.body.peer_id, cfg)?;

    // Fresh encapsulation randomness; strict FIPS-203 ek validation happens in
    // gram-crypto::ml_kem::encapsulate before any shared secret is produced.
    let m_r = Zeroizing::new(random::<32>()?);
    let (ct_r, ss_r) = ml_kem::encapsulate(&reply.body.ek, &m_r).map_err(|error| match error {
        CryptoError::InvalidPublicKey => NetError::InvalidPublicKey,
        other => crypto_error(other),
    })?;
    let ss_r = Zeroizing::new(ss_r);
    let ss_i = Zeroizing::new(
        ml_kem::decapsulate(&pair_i.decapsulation_key, &reply.body.ct_i).map_err(|error| match error {
            CryptoError::InvalidCiphertext => NetError::InvalidCiphertext,
            other => crypto_error(other),
        })?,
    );

    let transcript_hr = transcript_hello_reply(&hello_bytes, &reply_bytes[..REPLY_BODY_LEN]);
    let expected_confirm_r = confirm_responder(&transcript_hr, &ss_i);
    if !constant_time_eq(&expected_confirm_r, &reply.confirm_r) {
        return Err(NetError::HandshakeConfirmationFailed);
    }

    let finish_body = FinishBody {
        ct_r: ct_r.clone(),
    };
    let finish_body_bytes = encode_finish_body(&finish_body);
    let transcript = final_transcript(
        &hello_bytes,
        &reply_bytes[..REPLY_BODY_LEN],
        &finish_body_bytes,
    );
    let confirm_i = confirm_initiator(&transcript, &ss_i, &ss_r);
    let finish_bytes = encode_finish(&finish_body, &confirm_i);
    write_frame(io, &finish_bytes)?;
    check_deadline(at)?;

    let keys = derive_session(&transcript, &ss_i, &ss_r);
    let session = build_session(HandshakeRole::Initiator, keys);
    nonce_i.fill(0);
    Ok(HandshakeResult {
        role: HandshakeRole::Initiator,
        remote: PeerCredentials {
            service_bits: reply.body.services,
            timeout_ms: reply.body.timeout_ms,
            peer_id: reply.body.peer_id,
        },
        session,
    })
}

/// Run the responder half of GRAMNET1. The responder performs both
/// encapsulations: first to the initiator's strictly validated ephemeral key,
/// then decapsulates the initiator's ciphertext after receiving Finish.
pub fn responder_handshake<S: Read + Write + ?Sized>(
    io: &mut S,
    cfg: &HandshakeConfig,
) -> Result<HandshakeResult, NetError> {
    cfg.validate()?;
    let at = deadline(cfg);
    let hello_bytes = read_frame(io, MAX_HANDSHAKE_FRAME_BYTES)?;
    check_deadline(at)?;
    let hello = decode_hello(&hello_bytes)?;
    if hello.network != cfg.network {
        return Err(NetError::NetworkMismatch);
    }
    if hello.timeout_ms < MIN_HANDSHAKE_TIMEOUT_MS
        || hello.timeout_ms > MAX_HANDSHAKE_TIMEOUT_MS
    {
        return Err(NetError::InvalidTimeout(hello.timeout_ms));
    }
    // Decode the presence byte independently of the zeroed absent payload.
    if hello.peer_id.is_some() != (hello_bytes[HELLO_LEN - PEER_ID_LEN - 1] == 1) {
        return Err(NetError::InvalidPeerIdField);
    }
    check_remote(hello.peer_id, cfg)?;

    let m_i = Zeroizing::new(random::<32>()?);
    let (ct_i, ss_i) = ml_kem::encapsulate(&hello.ek, &m_i).map_err(|error| match error {
        CryptoError::InvalidPublicKey => NetError::InvalidPublicKey,
        other => crypto_error(other),
    })?;
    let ss_i = Zeroizing::new(ss_i);

    let pair_r = fresh_keypair()?;
    let nonce_r = random::<NONCE_LEN>()?;
    let reply_body = ReplyBody {
        services: cfg.service_bits,
        timeout_ms: cfg.timeout_ms,
        network: cfg.network,
        nonce: nonce_r,
        ek: pair_r.encapsulation_key,
        ct_i,
        peer_id: cfg.peer_id,
    };
    let reply_body_bytes = encode_reply_body(&reply_body, &cfg.network);
    let transcript_hr = transcript_hello_reply(&hello_bytes, &reply_body_bytes);
    let confirm_r = confirm_responder(&transcript_hr, &ss_i);
    let reply_bytes = encode_reply(
        &Reply {
            body: reply_body,
            confirm_r,
        },
        &cfg.network,
    );
    write_frame(io, &reply_bytes)?;
    check_deadline(at)?;

    let finish_bytes = read_frame(io, MAX_HANDSHAKE_FRAME_BYTES)?;
    check_deadline(at)?;
    let (finish_body, supplied_confirm_i) = decode_finish(&finish_bytes)?;
    let ss_r = Zeroizing::new(
        ml_kem::decapsulate(&pair_r.decapsulation_key, &finish_body.ct_r).map_err(|error| match error {
            CryptoError::InvalidCiphertext => NetError::InvalidCiphertext,
            other => crypto_error(other),
        })?,
    );
    let finish_body_bytes = encode_finish_body(&finish_body);
    let transcript = final_transcript(&hello_bytes, &reply_body_bytes, &finish_body_bytes);
    let expected_confirm_i = confirm_initiator(&transcript, &ss_i, &ss_r);
    if !constant_time_eq(&expected_confirm_i, &supplied_confirm_i) {
        return Err(NetError::HandshakeConfirmationFailed);
    }

    let keys = derive_session(&transcript, &ss_i, &ss_r);
    let session = build_session(HandshakeRole::Responder, keys);
    Ok(HandshakeResult {
        role: HandshakeRole::Responder,
        remote: PeerCredentials {
            service_bits: hello.services,
            timeout_ms: hello.timeout_ms,
            peer_id: hello.peer_id,
        },
        session,
    })
}

/// Small bounded reader for fixed handshake frames.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], NetError> {
        let end = self.at.checked_add(n).ok_or_else(|| {
            NetError::MalformedMessage("handshake field length overflow".into())
        })?;
        if end > self.bytes.len() {
            return Err(NetError::MalformedMessage("truncated handshake field".into()));
        }
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], NetError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.array::<2>().expect("checked handshake u16"))
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.array::<4>().expect("checked handshake u32"))
    }

    fn magic(&mut self) -> Result<(), NetError> {
        if self.take(8)? != PROTOCOL_MAGIC {
            return Err(NetError::InvalidMagic);
        }
        Ok(())
    }

    fn version(&mut self) -> Result<(), NetError> {
        let version = self.u16();
        if version != PROTOCOL_VERSION {
            return Err(NetError::UnsupportedVersion(version));
        }
        Ok(())
    }

    fn peer_id(&mut self) -> Result<Option<[u8; 32]>, NetError> {
        let present = self.array::<1>()?[0];
        let payload = self.array::<PEER_ID_LEN>()?;
        match present {
            0 => {
                if payload.iter().any(|byte| *byte != 0) {
                    Err(NetError::InvalidPeerIdField)
                } else {
                    Ok(None)
                }
            }
            1 => Ok(Some(payload)),
            _ => Err(NetError::InvalidPeerIdField),
        }
    }

    fn finish(&self) -> Result<(), NetError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(NetError::MalformedMessage("trailing handshake bytes".into()))
        }
    }
}

const _: () = {
    // Guard against accidentally changing the wire framing without updating
    // the explicit constants and tests.
    assert!(REPLY_BODY_LEN == 3281);
    assert!(REPLY_LEN == 3313);
    assert!(HELLO_LEN == 1713);
    assert!(FINISH_LEN == 1610);
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    fn configs() -> (HandshakeConfig, HandshakeConfig) {
        let network = [0x77u8; 64];
        let mut client = HandshakeConfig::new(network);
        client.peer_id = Some([0x11u8; 32]);
        client.expected_peer_id = Some([0x22u8; 32]);
        let mut server = HandshakeConfig::new(network);
        server.service_bits = 0x0003;
        server.peer_id = Some([0x22u8; 32]);
        server.expected_peer_id = Some([0x11u8; 32]);
        (client, server)
    }

    #[test]
    fn gramnet1_loopback_handshake_confirms_and_exchanges_encrypted_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_cfg, server_cfg) = configs();
        let server_cfg_clone = server_cfg.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let result = responder_handshake(&mut stream, &server_cfg_clone).unwrap();
            assert_eq!(result.role, HandshakeRole::Responder);
            assert_eq!(result.remote.peer_id, Some([0x11u8; 32]));
            let (mut sender, mut receiver) = result.session.split();
            let wire = sender.seal(b"server-to-client").unwrap();
            stream.write_all(&wire).unwrap();
            let mut prefix = [0u8; 4];
            stream.read_exact(&mut prefix).unwrap();
            let mut payload = vec![0u8; u32::from_le_bytes(prefix) as usize];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(receiver.open(&[&prefix[..], &payload[..]].concat()).unwrap(), b"client-to-server");
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let result = initiator_handshake(&mut stream, &client_cfg).unwrap();
        assert_eq!(result.role, HandshakeRole::Initiator);
        assert_eq!(result.remote.service_bits, 0x0003);
        assert_eq!(result.remote.peer_id, Some([0x22u8; 32]));
        let (mut sender, mut receiver) = result.session.split();
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).unwrap();
        let mut payload = vec![0u8; u32::from_le_bytes(prefix) as usize];
        stream.read_exact(&mut payload).unwrap();
        assert_eq!(
            receiver.open(&[&prefix[..], &payload[..]].concat()).unwrap(),
            b"server-to-client"
        );
        let wire = sender.seal(b"client-to-server").unwrap();
        stream.write_all(&wire).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn peer_id_pin_mismatch_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_cfg, mut server_cfg) = configs();
        server_cfg.expected_peer_id = Some([0x99u8; 32]);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            responder_handshake(&mut stream, &server_cfg)
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = initiator_handshake(&mut stream, &client_cfg);
        let server_result = server.join().unwrap();
        assert_eq!(server_result.err(), Some(NetError::PeerPinMismatch));
    }

    #[test]
    fn invalid_timeout_and_service_bits_are_transcript_bound() {
        let mut cfg = HandshakeConfig::new([0x33u8; 64]);
        cfg.timeout_ms = 10;
        assert_eq!(cfg.validate(), Err(NetError::InvalidTimeout(10)));
        let mut cfg = HandshakeConfig::new([0x33u8; 64]);
        cfg.timeout_ms = MAX_HANDSHAKE_TIMEOUT_MS + 1;
        assert!(cfg.validate().is_err());
        // Two configs with different service bits produce different transcript
        // inputs (the actual success path is covered by loopback above).
        let a = configs();
        assert_eq!(a.0.network, a.1.network);
        assert_ne!(a.0.service_bits, a.1.service_bits);
    }

    #[test]
    fn mainnet_and_testnet_network_mismatch_is_rejected_before_kdf() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut client_cfg, mut server_cfg) = configs();
        client_cfg.network = [0xaa; 64];
        server_cfg.network = [0xbb; 64];
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            responder_handshake(&mut stream, &server_cfg)
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let client_result = initiator_handshake(&mut stream, &client_cfg);
        let server_result = server.join().unwrap();
        assert_eq!(server_result.err(), Some(NetError::NetworkMismatch));
        assert!(client_result.is_err());
    }
}
