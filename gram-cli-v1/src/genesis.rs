#![forbid(unsafe_code)]
//! Fair-launch genesis derivation and deterministic zero-premine artifacts.
//!
//! Inputs: an anchor source (genesis seed), a network name and a timestamp.
//! Everything else is derived with the frozen `gram-pow` rules: chain id,
//! `g_pool1`, canonical empty state root, empty tx root, `MAX_TARGET`, the
//! least PoW nonce, the block id and the genesis header bytes.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::error::CliError;
use crate::secret::read_file_limited;

pub const GENESIS_CONFIG_FORMAT: &str = "gram-pool-v1-genesis-config/1";
pub const BLOCK0_FORMAT: &str = "gram-pool-v1-genesis-block0/1";
pub const GENESIS_ARTIFACT_FORMAT: &str = "gram-pool-v1-genesis/1";

pub type Hash = [u8; 64];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSpec {
    pub network: String,
    pub timestamp: u64,
    pub anchor_source: String,
    pub chain_id: Hash,
    pub g_pool1: [u32; 12],
}

impl ChainSpec {
    pub fn g_pool1_bytes(&self) -> Result<[u8; 48], CliError> {
        gram_pow::encode_digest_v1(&self.g_pool1)
            .map_err(|error| CliError::runtime(format!("g_pool1 encoding: {error}")))
    }
    pub fn chain_id_hex(&self) -> String {
        hex::encode(self.chain_id)
    }
    pub fn g_pool1_hex(&self) -> Result<String, CliError> {
        Ok(hex::encode(self.g_pool1_bytes()?))
    }
}

pub fn decode_hash_hex(text: &str) -> Result<Hash, CliError> {
    let text = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if text.len() != 128 {
        return Err(CliError::usage(format!(
            "a block/chain id must be exactly 128 hexadecimal characters (got {})",
            text.len()
        )));
    }
    let bytes = hex::decode(text).map_err(|_| CliError::usage("invalid hexadecimal id"))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_digest_hex(text: &str) -> Result<[u32; 12], CliError> {
    let text = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    let bytes = hex::decode(text)
        .map_err(|_| CliError::usage("digest must be canonical 48-byte hexadecimal"))?;
    gram_pow::decode_digest_v1(&bytes)
        .map_err(|error| CliError::usage(format!("invalid canonical digest: {error}")))
}

/// Resolve a genesis anchor source.
///
/// * `mainnet` — the frozen mainnet genesis seed.
/// * `hex:<64 hex>` or a bare 64-hex seed — an explicit 32-byte seed.
/// * `file:<path>` — a file with 64 hex characters or exactly 32 raw bytes.
pub fn resolve_anchor_seed(anchor_source: &str) -> Result<[u8; 32], CliError> {
    if anchor_source == "mainnet" {
        return Ok(gram_pow::mainnet_genesis_seed());
    }
    if let Some(path) = anchor_source.strip_prefix("file:") {
        let bytes = read_file_limited(Path::new(path), 4096)
            .map_err(|error| CliError::usage(format!("anchor source: {error}")))?;
        // Raw 32-byte seed files are loaded verbatim FIRST: whitespace bytes
        // (0x20, 0x0A, ...) inside a raw seed are seed material, not text
        // separators. Only files that are not exactly 32 bytes are treated as
        // trimmed hexadecimal text.
        if bytes.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bytes);
            return Ok(seed);
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| CliError::usage("anchor file is neither 64 hex characters nor 32 raw bytes"))?
            .trim();
        let decoded = hex::decode(text)
            .map_err(|_| CliError::usage("anchor file is neither 64 hex characters nor 32 raw bytes"))?;
        if decoded.len() != 32 {
            return Err(CliError::usage(
                "anchor file is neither 64 hex characters nor 32 raw bytes",
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        return Ok(seed);
    }
    let text = anchor_source.strip_prefix("hex:").unwrap_or(anchor_source);
    if text.len() == 64 {
        let decoded = hex::decode(text)
            .map_err(|_| CliError::usage("anchor seed is not hexadecimal"))?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        return Ok(seed);
    }
    Err(CliError::usage(
        "anchor source must be 'mainnet', a 64-hex seed, hex:<64 hex>, or file:<path>",
    ))
}

/// Resolve chain binding from `--chain-id` or from
/// `--anchor-source` + `--network` + `--timestamp` (`--genesis-time` alias).
pub fn chain_from_args(args: &Args) -> Result<ChainSpec, CliError> {
    let network = args
        .opt("network")
        .unwrap_or(gram_pow::GENESIS_NETWORK_NAME)
        .to_string();
    let timestamp = match args.opt("timestamp").or_else(|| args.opt("genesis-time")) {
        Some(text) => text
            .parse::<u64>()
            .map_err(|_| CliError::usage("--timestamp must be an unsigned 64-bit unix time"))?,
        None => gram_pow::GENESIS_TIME,
    };
    let anchor_source = args.opt("anchor-source").unwrap_or("mainnet").to_string();
    if let Some(text) = args.opt("chain-id") {
        let chain_id = decode_hash_hex(text)?;
        let g_pool1 = gram_pow::hash_pool_v1(&chain_id);
        return Ok(ChainSpec {
            network,
            timestamp,
            anchor_source,
            chain_id,
            g_pool1,
        });
    }
    if network.is_empty() || network.len() > u16::MAX as usize {
        return Err(CliError::usage("--network must be 1..=65535 bytes"));
    }
    let seed = resolve_anchor_seed(&anchor_source)?;
    let chain_id = gram_pow::derive_chain_id(&network, timestamp, &seed)
        .map_err(|error| CliError::runtime(format!("chain id derivation: {error}")))?;
    let g_pool1 = gram_pow::hash_pool_v1(&chain_id);
    Ok(ChainSpec {
        network,
        timestamp,
        anchor_source,
        chain_id,
        g_pool1,
    })
}

/// Fair-launch genesis parameters (all inputs fixed and canonical).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisConfig {
    pub format: String,
    pub version: u32,
    pub network: String,
    pub timestamp: u64,
    pub anchor_source: String,
    pub genesis_seed_hex: String,
    pub chain_id_hex: String,
    pub g_pool1_hex: String,
    pub empty_state_root_hex: String,
    pub target_hex: String,
    pub target_le_hex: String,
    pub max_target: bool,
    /// Must be empty. Verified explicitly so any premine is rejected with a
    /// clear error (unknown-field handling also rejects foreign allocation
    /// fields).
    pub premine: Vec<serde_json::Value>,
    pub premine_atoms: u64,
}

/// Canonical genesis block 0 view. Height 0 has no coinbase and no outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block0 {
    pub format: String,
    pub height: u64,
    pub timestamp: u64,
    pub chain_id_hex: String,
    pub g_pool1_hex: String,
    pub parent_block_id_hex: String,
    pub target_hex: String,
    pub target_le_hex: String,
    pub max_target: bool,
    pub nonce: u64,
    pub state_root_hex: String,
    pub tx_root_hex: String,
    pub block_id_hex: String,
    pub header_hex: String,
    pub outputs: Vec<serde_json::Value>,
    pub transactions: Vec<serde_json::Value>,
    pub coinbase_outputs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisArtifact {
    pub format: String,
    pub config: GenesisConfig,
    pub block0: Block0,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CommitmentBody<'a> {
    format: &'a str,
    config: &'a GenesisConfig,
    block0: &'a Block0,
}

/// Deterministic canonical bytes hashed by the artifact `sha256` commitment:
/// compact UTF-8 JSON of `{format, config, block0}` in declaration order.
pub fn commitment_bytes(artifact: &GenesisArtifact) -> Result<Vec<u8>, CliError> {
    let body = CommitmentBody {
        format: &artifact.format,
        config: &artifact.config,
        block0: &artifact.block0,
    };
    Ok(serde_json::to_vec(&body)?)
}

pub fn commitment_sha256(artifact: &GenesisArtifact) -> Result<String, CliError> {
    let bytes = commitment_bytes(artifact)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn max_target_be_hex() -> String {
    let mut big_endian = gram_pow::MAX_TARGET;
    big_endian.reverse();
    hex::encode(big_endian)
}

/// Generate a full genesis artifact. This performs the mandatory real
/// Argon2d PoW search for the least nonce satisfying `MAX_TARGET`.
pub fn generate(
    anchor_source: &str,
    network: &str,
    timestamp: u64,
) -> Result<GenesisArtifact, CliError> {
    if network.is_empty() || network.len() > u16::MAX as usize {
        return Err(CliError::usage("network must be 1..=65535 bytes"));
    }
    let seed = resolve_anchor_seed(anchor_source)?;
    let chain_id = gram_pow::derive_chain_id(network, timestamp, &seed)
        .map_err(|error| CliError::runtime(format!("chain id derivation: {error}")))?;
    let g_pool1 = gram_pow::hash_pool_v1(&chain_id);
    let g_pool1_bytes = gram_pow::encode_digest_v1(&g_pool1)
        .map_err(|error| CliError::runtime(format!("g_pool1: {error}")))?;
    let state_root = gram_storage::empty_state_root(&chain_id);
    let tx_root = gram_pow::tx_merkle_root(&[]);
    let header = gram_pow::mine_genesis_header_with_time(chain_id, state_root, timestamp)
        .map_err(|error| CliError::runtime(format!("genesis PoW: {error}")))?;
    if !header
        .meets_pow()
        .map_err(|error| CliError::runtime(format!("genesis PoW check: {error}")))?
    {
        return Err(CliError::runtime("mined genesis does not meet target"));
    }
    let target_be = max_target_be_hex();
    let target_le = hex::encode(gram_pow::MAX_TARGET);
    let config = GenesisConfig {
        format: GENESIS_CONFIG_FORMAT.into(),
        version: 1,
        network: network.to_string(),
        timestamp,
        anchor_source: anchor_source.to_string(),
        genesis_seed_hex: hex::encode(seed),
        chain_id_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1_bytes),
        empty_state_root_hex: hex::encode(state_root),
        target_hex: target_be.clone(),
        target_le_hex: target_le.clone(),
        max_target: true,
        premine: Vec::new(),
        premine_atoms: 0,
    };
    let block0 = Block0 {
        format: BLOCK0_FORMAT.into(),
        height: 0,
        timestamp,
        chain_id_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1_bytes),
        parent_block_id_hex: hex::encode([0u8; 64]),
        target_hex: target_be,
        target_le_hex: target_le,
        max_target: true,
        nonce: header.nonce,
        state_root_hex: hex::encode(state_root),
        tx_root_hex: hex::encode(tx_root),
        block_id_hex: hex::encode(header.block_id()),
        header_hex: hex::encode(header.encode()),
        outputs: Vec::new(),
        transactions: Vec::new(),
        coinbase_outputs: 0,
    };
    let mut artifact = GenesisArtifact {
        format: GENESIS_ARTIFACT_FORMAT.into(),
        config,
        block0,
        sha256: String::new(),
    };
    artifact.sha256 = commitment_sha256(&artifact)?;
    Ok(artifact)
}

fn bad(message: impl Into<String>) -> CliError {
    CliError::runtime(format!("invalid genesis artifact: {}", message.into()))
}

fn decode_hex_field(name: &str, value: &str, len: usize) -> Result<Vec<u8>, CliError> {
    if value.len() != len * 2 {
        return Err(bad(format!("{name} must be {len} bytes of hex")));
    }
    let bytes = hex::decode(value).map_err(|_| bad(format!("{name} is not hexadecimal")))?;
    if bytes.len() != len {
        return Err(bad(format!("{name} must be {len} bytes")));
    }
    Ok(bytes)
}

fn fixed<const N: usize>(name: &str, value: &str) -> Result<[u8; N], CliError> {
    let bytes = decode_hex_field(name, value, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Bind the human-readable `anchor_source` label to the embedded seed. The
/// embedded `genesis_seed_hex` already determines the chain id, so without
/// this check an attacker could claim `mainnet` (or any anchor label) while
/// substituting a rogue seed. `file:` anchors are not re-read at verification
/// time; their seed is still fixed by the embedded canonical chain id.
fn verify_anchor_source_binding(anchor_source: &str, seed: &[u8; 32]) -> Result<(), CliError> {
    if anchor_source == "mainnet" {
        if *seed != gram_pow::mainnet_genesis_seed() {
            return Err(bad(
                "anchor_source 'mainnet' requires genesis_seed_hex to equal gram_pow::mainnet_genesis_seed()",
            ));
        }
        return Ok(());
    }
    if anchor_source.starts_with("file:") {
        return Ok(());
    }
    let text = anchor_source.strip_prefix("hex:").unwrap_or(anchor_source);
    if text.len() == 64 {
        let decoded = hex::decode(text).map_err(|_| bad("anchor_source is not a valid 64-hex seed"))?;
        if decoded.len() != 32 || decoded.as_slice() != seed.as_slice() {
            return Err(bad(
                "anchor_source seed does not equal the embedded genesis_seed_hex",
            ));
        }
        return Ok(());
    }
    Err(bad(
        "anchor_source must be 'mainnet', a 64-hex seed, hex:<64 hex>, or file:<path>",
    ))
}

/// Fast structural verification: every canonical field, the premine rules,
/// the header shape, the block id and the sha256 commitment are checked. PoW
/// is checked once for the stated nonce; determinism of the *least* nonce is
/// checked by [`verify_full`].
pub fn verify_structure(artifact: &GenesisArtifact) -> Result<(), CliError> {
    if artifact.format != GENESIS_ARTIFACT_FORMAT {
        return Err(bad("unknown artifact format"));
    }
    let config = &artifact.config;
    let block0 = &artifact.block0;
    if config.format != GENESIS_CONFIG_FORMAT || config.version != 1 {
        return Err(bad("unknown GenesisConfig format/version"));
    }
    if block0.format != BLOCK0_FORMAT {
        return Err(bad("unknown Block0 format"));
    }
    if config.network.is_empty() || config.network.len() > u16::MAX as usize {
        return Err(bad("network must be 1..=65535 bytes"));
    }
    let seed = fixed::<32>("genesis_seed_hex", &config.genesis_seed_hex)?;
    let chain_id = fixed::<64>("chain_id_hex", &config.chain_id_hex)?;
    let expected_chain_id = gram_pow::derive_chain_id(&config.network, config.timestamp, &seed)
        .map_err(|error| bad(format!("chain id derivation: {error}")))?;
    if expected_chain_id != chain_id {
        return Err(bad(
            "chain_id does not equal SHA-512 domain derivation of network||timestamp||anchor seed",
        ));
    }
    let expected_g_pool1 = gram_pow::hash_pool_v1(&chain_id);
    let expected_g_bytes = gram_pow::encode_digest_v1(&expected_g_pool1)
        .map_err(|error| bad(format!("g_pool1: {error}")))?;
    if config.g_pool1_hex != hex::encode(expected_g_bytes) {
        return Err(bad("g_pool1 does not equal hash_pool_v1(chain_id)"));
    }
    // The advertised anchor label must agree with the embedded seed. This is
    // checked after the chain-id/g_pool1 binding so a rogue embedded seed is
    // caught as a chain-id mismatch first, and a consistent rogue seed that
    // merely claims `mainnet` is caught here.
    verify_anchor_source_binding(&config.anchor_source, &seed)?;
    // Fair launch: no premine, no allocations, no coinbase outputs.
    if !config.premine.is_empty() || config.premine_atoms != 0 {
        return Err(bad(
            "premine is forbidden: this is a fair-launch genesis with zero premine",
        ));
    }
    if !block0.outputs.is_empty() || block0.coinbase_outputs != 0 {
        return Err(bad(
            "premine is forbidden: block 0 must not contain outputs or a coinbase",
        ));
    }
    if !block0.transactions.is_empty() {
        return Err(bad("genesis block must not contain transactions"));
    }
    let expected_root = gram_storage::empty_state_root(&chain_id);
    let expected_tx_root = gram_pow::tx_merkle_root(&[]);
    let expected_target_be = max_target_be_hex();
    let expected_target_le = hex::encode(gram_pow::MAX_TARGET);
    if config.empty_state_root_hex != hex::encode(expected_root)
        || block0.state_root_hex != hex::encode(expected_root)
    {
        return Err(bad("state root is not the canonical empty state root"));
    }
    if config.target_hex != expected_target_be
        || block0.target_hex != expected_target_be
        || config.target_le_hex != expected_target_le
        || block0.target_le_hex != expected_target_le
        || !config.max_target
        || !block0.max_target
    {
        return Err(bad("genesis target must be MAX_TARGET"));
    }
    if !config.empty_state_root_hex.eq_ignore_ascii_case(&hex::encode(expected_root)) {
        return Err(bad("empty state root mismatch"));
    }
    if block0.height != 0 || block0.timestamp != config.timestamp {
        return Err(bad("block 0 height/timestamp mismatch"));
    }
    if block0.chain_id_hex != config.chain_id_hex || block0.g_pool1_hex != config.g_pool1_hex {
        return Err(bad("block 0 chain binding differs from GenesisConfig"));
    }
    let expected_parent = hex::encode([0u8; 64]);
    if block0.parent_block_id_hex != expected_parent {
        return Err(bad("genesis parent block id must be 64 zero bytes"));
    }
    if block0.tx_root_hex != hex::encode(expected_tx_root) {
        return Err(bad("genesis tx_root must be the empty merkle root"));
    }
    let header_bytes = decode_hex_field("header_hex", &block0.header_hex, gram_pow::HEADER_LEN)?;
    let header = gram_pow::Header::decode(&header_bytes)
        .map_err(|error| bad(format!("header_hex decode: {error}")))?;
    if header.version != gram_pow::HEADER_VERSION
        || header.height != 0
        || header.g != chain_id
        || header.parent_block_id != [0u8; 64]
        || header.timestamp != config.timestamp
        || header.target != gram_pow::MAX_TARGET
        || header.state_root != expected_root
        || header.tx_root != expected_tx_root
        || header.nonce != block0.nonce
    {
        return Err(bad("header fields do not match the canonical genesis"));
    }
    if hex::encode(header.encode()) != block0.header_hex {
        return Err(bad("header_hex is not canonical"));
    }
    if hex::encode(header.block_id()) != block0.block_id_hex {
        return Err(bad("block_id does not equal the header block id"));
    }
    if !header.meets_pow().map_err(|error| bad(format!("PoW: {error}")))? {
        return Err(bad("header nonce does not satisfy MAX_TARGET"));
    }
    let expected_sha = commitment_sha256(artifact)?;
    if artifact.sha256 != expected_sha {
        return Err(bad(
            "sha256 commitment mismatch (artifact was modified or is not canonical)",
        ));
    }
    Ok(())
}

/// Full verification: structural checks plus deterministic least-nonce PoW
/// (re-runs the genesis search and requires the same nonce/header).
pub fn verify_full(artifact: &GenesisArtifact) -> Result<(), CliError> {
    verify_structure(artifact)?;
    let config = &artifact.config;
    let seed = fixed::<32>("genesis_seed_hex", &config.genesis_seed_hex)?;
    let chain_id = fixed::<64>("chain_id_hex", &config.chain_id_hex)?;
    let network_ok = gram_pow::derive_chain_id(&config.network, config.timestamp, &seed)
        .map(|derived| derived == chain_id)
        .unwrap_or(false);
    if !network_ok {
        return Err(bad("chain id derivation mismatch"));
    }
    let root = gram_storage::empty_state_root(&chain_id);
    let expected = gram_pow::mine_genesis_header_with_time(chain_id, root, config.timestamp)
        .map_err(|error| bad(format!("genesis search: {error}")))?;
    if expected.nonce != artifact.block0.nonce {
        return Err(bad(
            "nonce is not the least nonce satisfying MAX_TARGET (non-deterministic genesis)",
        ));
    }
    if hex::encode(expected.encode()) != artifact.block0.header_hex {
        return Err(bad("header differs from the deterministic genesis header"));
    }
    Ok(())
}

/// Parse JSON artifact (bounded size) and verify its internal shape.
pub fn parse_artifact(bytes: &[u8]) -> Result<GenesisArtifact, CliError> {
    serde_json::from_slice(bytes).map_err(|error| bad(format!("JSON: {error}")))
}
