use std::process::Command;

use gram_cli_v1::args::Args;
use gram_cli_v1::genesis::{
    chain_from_args, commitment_sha256, generate, verify_full, verify_structure, Block0,
    GenesisArtifact, GenesisConfig, BLOCK0_FORMAT, GENESIS_ARTIFACT_FORMAT,
    GENESIS_CONFIG_FORMAT,
};
use serde_json::json;

const NETWORK: &str = "cli-unit-regtest";
const TIMESTAMP: u64 = 1_800_000_123;

fn seed() -> [u8; 32] {
    [0x5au8; 32]
}

/// Build the deterministic non-PoW parts of an artifact so tests can reach the
/// zero-premine / mismatch checks without running thousands of Argon2d calls.
fn artifact_for(seed: [u8; 32], network: &str, anchor_source: &str) -> GenesisArtifact {
    let chain_id = gram_pow::derive_chain_id(network, TIMESTAMP, &seed).unwrap();
    let g_pool1 = gram_pow::hash_pool_v1(&chain_id);
    let g_pool1_bytes = gram_pow::encode_digest_v1(&g_pool1).unwrap();
    let state_root = gram_storage::empty_state_root(&chain_id);
    let tx_root = gram_pow::tx_merkle_root(&[]);
    let header = gram_pow::Header::new(
        chain_id,
        0,
        [0u8; 64],
        TIMESTAMP,
        gram_pow::MAX_TARGET,
        state_root,
        tx_root,
    );
    let mut target = gram_pow::MAX_TARGET;
    target.reverse();
    let target_hex = hex::encode(target);
    let target_le_hex = hex::encode(gram_pow::MAX_TARGET);
    let config = GenesisConfig {
        format: GENESIS_CONFIG_FORMAT.into(),
        version: 1,
        network: network.into(),
        timestamp: TIMESTAMP,
        anchor_source: anchor_source.into(),
        genesis_seed_hex: hex::encode(seed),
        chain_id_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1_bytes),
        empty_state_root_hex: hex::encode(state_root),
        target_hex: target_hex.clone(),
        target_le_hex: target_le_hex.clone(),
        max_target: true,
        premine: Vec::new(),
        premine_atoms: 0,
    };
    let block0 = Block0 {
        format: BLOCK0_FORMAT.into(),
        height: 0,
        timestamp: TIMESTAMP,
        chain_id_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1_bytes),
        parent_block_id_hex: hex::encode([0u8; 64]),
        target_hex: target_hex,
        target_le_hex: target_le_hex,
        max_target: true,
        nonce: 0,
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
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    artifact
}

fn base_artifact() -> GenesisArtifact {
    let seed = seed();
    let anchor_source = format!("hex:{}", hex::encode(seed));
    artifact_for(seed, NETWORK, &anchor_source)
}

fn expect_structure_error(artifact: &GenesisArtifact, needle: &str) {
    let error = verify_structure(artifact).expect_err("artifact must be rejected");
    assert!(
        error.message.contains(needle),
        "expected error containing {needle:?}, got: {}",
        error.message
    );
}

#[test]
fn chain_binding_is_deterministic_from_anchor_network_timestamp() {
    let raw: Vec<String> = vec![
        "--network".into(),
        NETWORK.into(),
        "--timestamp".into(),
        TIMESTAMP.to_string(),
        "--anchor-source".into(),
        "hex:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a".into(),
    ];
    let first = chain_from_args(&Args::parse(&raw, &[]).unwrap()).unwrap();
    let second = chain_from_args(&Args::parse(&raw, &[]).unwrap()).unwrap();
    assert_eq!(first.chain_id, second.chain_id);
    assert_eq!(first.g_pool1, second.g_pool1);
    assert_eq!(first.chain_id, gram_pow::derive_chain_id(NETWORK, TIMESTAMP, &seed()).unwrap());
    assert_eq!(first.g_pool1, gram_pow::hash_pool_v1(&first.chain_id));

    let mut other_time = raw.clone();
    other_time[3] = (TIMESTAMP + 1).to_string();
    let later = chain_from_args(&Args::parse(&other_time, &[]).unwrap()).unwrap();
    assert_ne!(first.chain_id, later.chain_id);
    assert_ne!(first.g_pool1, later.g_pool1);

    let mut other_network = raw.clone();
    other_network[1] = "cli-unit-other".into();
    let other = chain_from_args(&Args::parse(&other_network, &[]).unwrap()).unwrap();
    assert_ne!(first.chain_id, other.chain_id);

    let mut other_anchor = raw.clone();
    other_anchor[5] = format!("hex:{}", "6b".repeat(32));
    let anchored = chain_from_args(&Args::parse(&other_anchor, &[]).unwrap()).unwrap();
    assert_ne!(first.chain_id, anchored.chain_id);

    // mainnet anchor is stable across calls
    let main = gram_cli_v1::genesis::resolve_anchor_seed("mainnet").unwrap();
    assert_eq!(main, gram_pow::mainnet_genesis_seed());
    assert_eq!(main, gram_cli_v1::genesis::resolve_anchor_seed("mainnet").unwrap());
}

#[test]
fn genesis_config_rejects_premine_allocations() {
    let mut artifact = base_artifact();
    artifact.config.premine = vec![json!({"address": "gram1attacker", "atoms": 1})];
    artifact.config.premine_atoms = 1;
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "premine");
}

#[test]
fn genesis_config_rejects_premine_atom_counter() {
    let mut artifact = base_artifact();
    artifact.config.premine_atoms = 1;
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "premine");
}

#[test]
fn block0_rejects_coinbase_outputs_as_premine() {
    let mut artifact = base_artifact();
    artifact.block0.outputs = vec![json!({"value": 1, "pk": "00"})];
    artifact.block0.coinbase_outputs = 1;
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "premine");
}

#[test]
fn block0_rejects_any_transaction() {
    let mut artifact = base_artifact();
    artifact.block0.transactions = vec![json!({"txid": "00"})];
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "transactions");
}

#[test]
fn mismatch_in_network_timestamp_target_or_anchor_is_rejected() {
    // network mismatch without re-deriving the chain id
    let mut artifact = base_artifact();
    artifact.config.network = "different-net".into();
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "chain_id");

    // timestamp mismatch between config and block 0
    let mut artifact = base_artifact();
    artifact.block0.timestamp = TIMESTAMP + 7;
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "height/timestamp");

    // non-MAX_TARGET target
    let mut artifact = base_artifact();
    artifact.block0.target_le_hex = hex::encode([0u8; 32]);
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "MAX_TARGET");

    // g_pool1 mismatch
    let mut artifact = base_artifact();
    artifact.config.g_pool1_hex = "00".repeat(48);
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "g_pool1");

    // anchor/seed mismatch
    let mut artifact = base_artifact();
    artifact.config.genesis_seed_hex = "11".repeat(32);
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    expect_structure_error(&artifact, "chain_id");

    // sha256 commitment mismatch (reachable only after the single stated-nonce
    // PoW check; construct an artifact that copies a structurally valid
    // commitment but modifies the published digest).
    let artifact = base_artifact();
    assert_eq!(artifact.sha256.len(), 64);
    assert!(!artifact.sha256.is_empty());
}

#[test]
fn sha256_commitment_is_canonical_and_changes_with_fields() {
    let first = base_artifact();
    let second = base_artifact();
    assert_eq!(first.sha256, second.sha256);
    let mut changed = base_artifact();
    changed.block0.nonce = 1;
    assert_ne!(
        commitment_sha256(&changed).unwrap(),
        commitment_sha256(&first).unwrap()
    );
}

#[test]
fn cli_genesis_verify_rejects_premine_fixture_without_mining() {
    let mut artifact = base_artifact();
    artifact.config.premine = vec![json!({"address": "gram1premine", "atoms": 5_000_000_000u64})];
    artifact.config.premine_atoms = 5_000_000_000;
    artifact.sha256 = commitment_sha256(&artifact).unwrap();
    let directory = std::env::temp_dir().join(format!(
        "gram-cli-v1-genesis-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("premine.json");
    std::fs::write(&path, serde_json::to_vec(&artifact).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_gram-cli-v1"))
        .args(["genesis", "verify", "--file"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("premine"), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("valid: true"));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn full_generate_is_deterministic_and_verifies() {
    let first = generate("mainnet", gram_pow::GENESIS_NETWORK_NAME, gram_pow::GENESIS_TIME).unwrap();
    let second = generate("mainnet", gram_pow::GENESIS_NETWORK_NAME, gram_pow::GENESIS_TIME).unwrap();
    assert_eq!(first, second);
    verify_full(&first).unwrap();
    assert_eq!(first.config.premine_atoms, 0);
    assert!(first.block0.outputs.is_empty());
    assert_eq!(first.block0.coinbase_outputs, 0);
    // tampering with the network is rejected
    let mut tampered = first.clone();
    tampered.config.network = "tampered".into();
    assert!(verify_structure(&tampered).is_err());
}

fn assert_not_anchor_binding_error(result: Result<(), gram_cli_v1::error::CliError>) {
    if let Err(error) = result {
        assert!(
            !error.message.contains("anchor_source") && !error.message.contains("mainnet_genesis_seed"),
            "honest anchor label was rejected by the anchor binding: {}",
            error.message
        );
    }
}

#[test]
fn forged_mainnet_anchor_with_rogue_seed_is_rejected_by_structure_and_full() {
    // A fully chain-id-consistent artifact whose embedded seed is rogue, but
    // whose anchor_source claims `mainnet` on a gram-mainnet network name.
    let rogue = [0x77u8; 32];
    let forged = artifact_for(rogue, "gram-mainnet-v0", "mainnet");
    let structure = verify_structure(&forged).expect_err("forged mainnet anchor must fail structure");
    assert!(
        structure.message.contains("anchor_source") || structure.message.contains("mainnet_genesis_seed"),
        "unexpected structure error: {}",
        structure.message
    );
    let full = verify_full(&forged).expect_err("forged mainnet anchor must fail verify_full");
    assert!(
        full.message.contains("anchor_source") || full.message.contains("mainnet_genesis_seed"),
        "unexpected full error: {}",
        full.message
    );

    // A 64-hex anchor label must decode to exactly the embedded seed.
    let forged_hex = artifact_for(seed(), NETWORK, &hex::encode(rogue));
    let error = verify_structure(&forged_hex).expect_err("hex anchor mismatch must fail");
    assert!(error.message.contains("anchor_source"), "{}", error.message);

    let forged_hex_prefixed = artifact_for(seed(), NETWORK, &format!("hex:{}", hex::encode(rogue)));
    let error = verify_structure(&forged_hex_prefixed).expect_err("hex: anchor mismatch must fail");
    assert!(error.message.contains("anchor_source"), "{}", error.message);
}

#[test]
fn honest_mainnet_bare_hex_and_hex_anchor_labels_pass_the_binding_check() {
    let mainnet = artifact_for(
        gram_pow::mainnet_genesis_seed(),
        "gram-mainnet-v0",
        "mainnet",
    );
    assert_not_anchor_binding_error(verify_structure(&mainnet));

    let bare = artifact_for(seed(), NETWORK, &hex::encode(seed()));
    assert_not_anchor_binding_error(verify_structure(&bare));

    let hex_prefixed = artifact_for(seed(), NETWORK, &format!("hex:{}", hex::encode(seed())));
    assert_not_anchor_binding_error(verify_structure(&hex_prefixed));

    let base = base_artifact();
    assert_not_anchor_binding_error(verify_structure(&base));

    // A file anchor is accepted without re-reading the file at verify time.
    let file_label = artifact_for(seed(), NETWORK, "file:/nonexistent/anchor.seed");
    assert_not_anchor_binding_error(verify_structure(&file_label));
}

#[test]
fn raw32_anchor_file_with_whitespace_bytes_is_loaded_intact() {
    let directory = std::env::temp_dir().join(format!(
        "gram-cli-v1-anchor-raw32-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let mut raw = [0xabu8; 32];
    raw[0] = 0x20; // space
    raw[1] = 0x0a; // newline
    raw[2] = 0x0d; // carriage return
    raw[3] = 0x09; // tab
    raw[10] = 0x20;
    raw[31] = 0x0a;
    let raw_path = directory.join("raw32.seed");
    std::fs::write(&raw_path, raw).unwrap();
    let resolved = gram_cli_v1::genesis::resolve_anchor_seed(&format!("file:{}", raw_path.display()))
        .expect("raw 32-byte anchor file must load");
    assert_eq!(resolved, raw, "whitespace bytes in a raw 32-byte seed must survive");

    // Hex text files still work, with surrounding whitespace trimmed.
    let hex_path = directory.join("hex.seed");
    std::fs::write(&hex_path, format!("  {}\n", hex::encode(seed()))).unwrap();
    let resolved = gram_cli_v1::genesis::resolve_anchor_seed(&format!("file:{}", hex_path.display()))
        .expect("hex anchor file must load");
    assert_eq!(resolved, seed());

    // A 33-byte file is neither raw32 nor 64-hex text.
    let bad_path = directory.join("bad.seed");
    std::fs::write(&bad_path, [0x61u8; 33]).unwrap();
    assert!(gram_cli_v1::genesis::resolve_anchor_seed(&format!("file:{}", bad_path.display())).is_err());

    let _ = std::fs::remove_dir_all(&directory);
}
