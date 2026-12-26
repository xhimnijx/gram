//! Minimal Phase 4 Step 2 operator CLI: genesis, wallet, view, scan, status.
//!
//! This CLI is offline. It does not start a live RPC server or a validator
//! node; the library crates provide those composition points. Deterministic
//! genesis validator seeds are development-only and must never secure value.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::io;
use std::process;

use gram_consensus::{
    genesis_block_hash, MAX_BLOCK_BYTES, MAX_BLOCK_TXS, QUORUM, VALIDATOR_COUNT,
};
use gram_crypto::ml_dsa_validator_only::generate_key_pair;
use gram_node::{CANONICAL_PROOF_BYTES, CANONICAL_STATEMENT_BYTES, PINNED_GUEST_IMAGE_ID};
use gram_state::{GenesisConfig, State};
use gram_types::{hash_tagged, validator_id, Hash, ML_DSA_87_PUBLIC_KEY_LEN, PROTOCOL_VERSION};
use gram_wallet::{encrypt_note, WalletError, WalletKeys};
use serde_json::{json, Value};

type CliResult<T> = Result<T, Box<dyn Error>>;

const MAX_WALLET_ADDRESSES: u32 = 64;

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message.into()))
}

fn main() {
    if let Err(error) = run(env::args().skip(1).collect()) {
        eprintln!("gram-cli: {error}");
        process::exit(2);
    }
}

fn usage() -> &'static str {
    "gram-cli <command> [flags]\n\
\n\
  genesis [--label gram-devnet] [--nonce 0]\n\
  wallet  --chain-id <128-hex> --seed <64-hex> [--account 0] [--count 1]\n\
  view    --chain-id <128-hex> --seed <64-hex> [--account 0] [--index 0]\n\
  scan    --chain-id <128-hex> --seed <64-hex> [--account 0] [--index 0]\n\
          [--output-index 0] --commitment <128-hex> --ciphertext <hex>\n\
  status\n\
  help\n\
\n\
All keys and addresses are local outputs; no command logs a spend secret.\n"
}

fn run(args: Vec<String>) -> CliResult<()> {
    let Some(command) = args.first() else {
        print!("{}", usage());
        return Ok(());
    };
    if matches!(command.as_str(), "help" | "--help" | "-h") {
        print!("{}", usage());
        return Ok(());
    }
    let flags = parse_flags(&args[1..])?;
    let output = match command.as_str() {
        "genesis" => {
            let label = flags
                .get("label")
                .map(String::as_str)
                .unwrap_or("gram-devnet");
            let nonce = optional_u64(&flags, "nonce", 0)?;
            genesis_json(label, nonce)?
        }
        "wallet" => wallet_json(&flags)?,
        "view" => view_json(&flags)?,
        "scan" => scan_json(&flags)?,
        "status" => status_json(),
        other => return Err(invalid(format!("unknown command `{other}`; run help"))),
    };
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

fn parse_flags(args: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut flags = BTreeMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let flag = &args[index];
        if !flag.starts_with("--") || flag.len() <= 2 {
            return Err(invalid(format!(
                "expected --flag value at argument {index}, got `{flag}`"
            )));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| invalid(format!("missing value for {flag}")))?;
        if flags.insert(flag[2..].to_string(), value.clone()).is_some() {
            return Err(invalid(format!("duplicate flag {flag}")));
        }
        index += 2;
    }
    Ok(flags)
}

fn required<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> CliResult<&'a str> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| invalid(format!("missing required flag --{key}")))
}

fn optional_u64(
    flags: &BTreeMap<String, String>,
    key: &str,
    default: u64,
) -> CliResult<u64> {
    match flags.get(key) {
        None => Ok(default),
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| invalid(format!("--{key} must be an unsigned 64-bit integer"))),
    }
}

fn optional_u32(
    flags: &BTreeMap<String, String>,
    key: &str,
    default: u32,
) -> CliResult<u32> {
    match flags.get(key) {
        None => Ok(default),
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| invalid(format!("--{key} must be an unsigned 32-bit integer"))),
    }
}

fn address_count_for_index(index: u32) -> CliResult<u32> {
    let count = index
        .checked_add(1)
        .ok_or_else(|| invalid("--index is too large"))?;
    if count > MAX_WALLET_ADDRESSES {
        return Err(invalid(format!(
            "--index must be in 0..={}",
            MAX_WALLET_ADDRESSES - 1
        )));
    }
    Ok(count)
}

fn hex_fixed<const N: usize>(value: &str, label: &str) -> CliResult<[u8; N]> {
    let decoded = hex::decode(value)
        .map_err(|_| invalid(format!("{label} must be valid hexadecimal")))?;
    decoded.try_into().map_err(|bytes: Vec<u8>| {
        invalid(format!(
            "{label} must be exactly {N} bytes, got {}",
            bytes.len()
        ))
    })
}

fn chain_id_from_flags(flags: &BTreeMap<String, String>) -> CliResult<Hash> {
    hex_fixed::<64>(required(flags, "chain-id")?, "--chain-id")
}

fn seed_from_flags(flags: &BTreeMap<String, String>) -> CliResult<[u8; 32]> {
    hex_fixed::<32>(required(flags, "seed")?, "--seed")
}

fn dev_validator_seed(label: &str, index: u32) -> [u8; 32] {
    let digest = hash_tagged(
        "gram/v0/cli/genesis-validator",
        &[label.as_bytes(), &index.to_le_bytes()],
    );
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest[..32]);
    seed
}

fn genesis_json(label: &str, nonce: u64) -> CliResult<Value> {
    let mut public_keys: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = Vec::with_capacity(VALIDATOR_COUNT);
    let mut validators = Vec::with_capacity(VALIDATOR_COUNT);
    for index in 0..VALIDATOR_COUNT as u32 {
        let seed = dev_validator_seed(label, index);
        let pair = generate_key_pair(&seed);
        public_keys.push(pair.verification_key);
        validators.push(json!({
            "index": index,
            "validator_id": hex::encode(validator_id(&pair.verification_key)),
            "public_key": hex::encode(pair.verification_key),
        }));
    }
    let genesis = GenesisConfig {
        protocol_version: PROTOCOL_VERSION,
        network_label: label.as_bytes().to_vec(),
        genesis_validator_pubkeys: public_keys,
        genesis_nonce: nonce,
    };
    let chain_id = genesis.chain_id();
    let state = State::genesis(&genesis, &[])?;
    let genesis_hash = genesis_block_hash(&chain_id, &state.state_root());
    Ok(json!({
        "protocol_version": PROTOCOL_VERSION,
        "network_label": label,
        "genesis_nonce": nonce,
        "chain_id": hex::encode(chain_id),
        "genesis_state_root": hex::encode(state.state_root()),
        "genesis_block_hash": hex::encode(genesis_hash),
        "validators": validators,
        "warning": "deterministic development validator seeds; never use this genesis for value"
    }))
}

fn wallet_json(flags: &BTreeMap<String, String>) -> CliResult<Value> {
    let g = chain_id_from_flags(flags)?;
    let seed = seed_from_flags(flags)?;
    let account = optional_u32(flags, "account", 0)?;
    let count = optional_u32(flags, "count", 1)?;
    if count == 0 || count > MAX_WALLET_ADDRESSES {
        return Err(invalid(format!(
            "--count must be in 1..={MAX_WALLET_ADDRESSES}"
        )));
    }
    let wallet = WalletKeys::from_seed(g, &seed, account, count)?;
    let mut addresses = Vec::with_capacity(count as usize);
    for index in 0..count {
        let bundle = wallet.bundle(index)?;
        addresses.push(json!({
            "index": index,
            "address": hex::encode(bundle.address),
            "ak": hex::encode(bundle.ak),
            "nfpk": hex::encode(bundle.nfpk),
            "h_ek": hex::encode(bundle.h_ek),
            "ek_kem": hex::encode(bundle.ek_kem),
        }));
    }
    Ok(json!({
        "chain_id": hex::encode(g),
        "account": account,
        "address_count": count,
        "scan_h_ek": hex::encode(wallet.scan.h_ek),
        "addresses": addresses,
        "warning": "address bundles are public receive material; spend and scan secrets are never printed"
    }))
}

fn view_json(flags: &BTreeMap<String, String>) -> CliResult<Value> {
    let g = chain_id_from_flags(flags)?;
    let seed = seed_from_flags(flags)?;
    let account = optional_u32(flags, "account", 0)?;
    let index = optional_u32(flags, "index", 0)?;
    let address_count = address_count_for_index(index)?;
    let wallet = WalletKeys::from_seed(g, &seed, account, address_count)?;
    let view = wallet.export_view_key(index)?;
    let address = view.address(&g);
    Ok(json!({
        "chain_id": hex::encode(g),
        "account": account,
        "address_index": index,
        "address": hex::encode(address),
        "ak": hex::encode(view.ak),
        "nfpk": hex::encode(view.nfpk),
        "h_ek": hex::encode(view.h_ek),
        "dk_kem": hex::encode(view.dk_kem),
        "nk": hex::encode(view.nk),
        "warning": "secret local capability: this view key decrypts notes and derives nullifiers but cannot spend"
    }))
}

fn scan_json(flags: &BTreeMap<String, String>) -> CliResult<Value> {
    let g = chain_id_from_flags(flags)?;
    let seed = seed_from_flags(flags)?;
    let account = optional_u32(flags, "account", 0)?;
    let index = optional_u32(flags, "index", 0)?;
    let address_count = address_count_for_index(index)?;
    let output_index = u8::try_from(optional_u32(flags, "output-index", 0)?)
        .map_err(|_| invalid("--output-index must fit a byte"))?;
    let commitment: Hash = hex_fixed::<64>(required(flags, "commitment")?, "--commitment")?;
    let ciphertext = hex::decode(required(flags, "ciphertext")?)
        .map_err(|_| invalid("--ciphertext must be valid hexadecimal"))?;
    let wallet = WalletKeys::from_seed(g, &seed, account, address_count)?;
    match wallet.scan(output_index, &commitment, &ciphertext) {
        Ok(scanned) => Ok(json!({
            "result": "note",
            "chain_id": hex::encode(g),
            "account": account,
            "address_index": scanned.address_index,
            "output_index": output_index,
            "commitment": hex::encode(scanned.note.commitment),
            "nullifier": hex::encode(scanned.nullifier),
            "note": {
                "version": scanned.note.version,
                "asset": scanned.note.asset,
                "value": scanned.note.value,
                "address": hex::encode(scanned.note.address),
                "rho": hex::encode(scanned.note.rho),
                "rcm": hex::encode(scanned.note.rcm),
            }
        })),
        Err(WalletError::NotMine) => Ok(json!({
            "result": "not_mine",
            "chain_id": hex::encode(g)
        })),
        Err(error) => Err(Box::new(error)),
    }
}

fn status_json() -> Value {
    json!({
        "phase": 4,
        "mode": "offline",
        "protocol_version": PROTOCOL_VERSION,
        "validators": VALIDATOR_COUNT,
        "quorum": QUORUM,
        "max_block_bytes": MAX_BLOCK_BYTES,
        "max_block_transactions": MAX_BLOCK_TXS,
        "canonical_proof_bytes": CANONICAL_PROOF_BYTES,
        "canonical_statement_bytes": CANONICAL_STATEMENT_BYTES,
        "pinned_guest_image_id": PINNED_GUEST_IMAGE_ID,
        "verifier": "gram-zk-verifier::verify_canonical through gram-node::NodeVerifier",
        "consensus": "fixed-4-validator ML-DSA-87, quorum 3, signed prevotes/precommits",
        "limitation": "no live RPC/status server is included in Phase 4 Step 2"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_output_is_deterministic_four_validator_and_domain_separated() {
        let a = genesis_json("cli-unit", 7).unwrap();
        let b = genesis_json("cli-unit", 7).unwrap();
        let c = genesis_json("cli-unit", 8).unwrap();
        let d = genesis_json("cli-unit-other", 7).unwrap();
        assert_eq!(a, b);
        assert_ne!(a["chain_id"], c["chain_id"]);
        assert_ne!(a["chain_id"], d["chain_id"]);
        assert_eq!(a["validators"].as_array().unwrap().len(), 4);
        assert_eq!(a["validators"][0]["index"], 0);
        assert_ne!(a["chain_id"], a["genesis_block_hash"]);
        assert_eq!(a["chain_id"].as_str().unwrap().len(), 128);
        assert_eq!(a["genesis_state_root"].as_str().unwrap().len(), 128);
    }

    #[test]
    fn wallet_and_view_derive_the_same_public_address_without_spend_secret() {
        let genesis = genesis_json("cli-unit", 7).unwrap();
        let chain = genesis["chain_id"].as_str().unwrap().to_string();
        let seed = hex::encode([0x5Au8; 32]);
        let mut flags = BTreeMap::new();
        flags.insert("chain-id".to_string(), chain);
        flags.insert("seed".to_string(), seed);
        let wallet = wallet_json(&flags).unwrap();
        let view = view_json(&flags).unwrap();
        assert_eq!(wallet["addresses"][0]["address"], view["address"]);
        assert_eq!(wallet["addresses"][0]["ak"], view["ak"]);
        assert_eq!(wallet["addresses"][0]["nfpk"], view["nfpk"]);
        assert_eq!(wallet["addresses"][0]["h_ek"], view["h_ek"]);
        assert!(view.get("sk_spend").is_none());
        assert_eq!(view["warning"].as_str().unwrap().contains("cannot spend"), true);
    }

    #[test]
    fn scan_cli_recovers_value_and_rejects_another_seed_as_not_mine() {
        let genesis = genesis_json("cli-unit", 7).unwrap();
        let chain_hex = genesis["chain_id"].as_str().unwrap().to_string();
        let chain: Hash = hex_fixed::<64>(&chain_hex, "chain").unwrap();
        let seed = [0x5Au8; 32];
        let wallet = WalletKeys::from_seed(chain, &seed, 0, 1).unwrap();
        let bundle = wallet.bundle(0).unwrap();
        let encrypted = encrypt_note(&chain, 0, &bundle, 123, [1u8; 32], [2u8; 32]).unwrap();

        let mut flags = BTreeMap::new();
        flags.insert("chain-id".to_string(), chain_hex);
        flags.insert("seed".to_string(), hex::encode(seed));
        flags.insert(
            "commitment".to_string(),
            hex::encode(encrypted.commitment),
        );
        flags.insert(
            "ciphertext".to_string(),
            hex::encode(encrypted.ciphertext.0),
        );
        let scanned = scan_json(&flags).unwrap();
        assert_eq!(scanned["result"], "note");
        assert_eq!(scanned["note"]["value"], 123);
        assert_eq!(scanned["address_index"], 0);

        flags.insert("seed".to_string(), hex::encode([0x6Bu8; 32]));
        let other = scan_json(&flags).unwrap();
        assert_eq!(other["result"], "not_mine");
    }

    #[test]
    fn view_and_scan_index_arithmetic_is_checked_and_bounded_to_64_addresses() {
        assert_eq!(address_count_for_index(0).unwrap(), 1);
        assert_eq!(address_count_for_index(63).unwrap(), 64);
        assert!(address_count_for_index(64).is_err());
        assert!(address_count_for_index(1_000_000_000).is_err());
        assert!(address_count_for_index(u32::MAX).is_err());

        let genesis = genesis_json("cli-unit", 7).unwrap();
        let chain = genesis["chain_id"].as_str().unwrap().to_string();
        let mut flags = BTreeMap::new();
        flags.insert("chain-id".to_string(), chain);
        flags.insert("seed".to_string(), hex::encode([0x5Au8; 32]));
        for index in [64u32, 1_000_000_000, u32::MAX] {
            flags.insert("index".to_string(), index.to_string());
            assert!(view_json(&flags).is_err(), "view accepted --index {index}");
            assert!(scan_json(&flags).is_err(), "scan accepted --index {index}");
        }
    }

    #[test]
    fn flags_parse_strictly_and_status_reports_the_pinned_boundary() {
        let flags = parse_flags(&[
            "--label".to_string(),
            "x".to_string(),
            "--nonce".to_string(),
            "9".to_string(),
        ])
        .unwrap();
        assert_eq!(flags["label"], "x");
        assert_eq!(optional_u64(&flags, "nonce", 0).unwrap(), 9);
        assert!(parse_flags(&["orphan".to_string()]).is_err());
        assert!(parse_flags(&["--x".to_string()]).is_err());
        let status = status_json();
        assert_eq!(status["validators"], 4);
        assert_eq!(status["quorum"], 3);
        assert_eq!(status["canonical_proof_bytes"], 223_007);
        assert_eq!(status["canonical_statement_bytes"], 547);
    }
}
