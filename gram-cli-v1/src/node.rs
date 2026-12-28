#![forbid(unsafe_code)]
//! `node` subcommand: wraps the frozen `NodeV1Config` / `NodeV1` lifecycle
//! (strict storage + mempool + optional P2P + RPC + Stratum) with graceful
//! SIGINT/SIGTERM shutdown.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gram_net::P2pConfig;
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_pow::{CoinbaseOutputV1, DigestV1};
use gram_rpc::{BearerToken, RpcConfig, StratumConfig, SystemClock};
use gram_storage::PruneMode;
use serde_json::Value;

use crate::args::Args;
use crate::error::CliError;
use crate::genesis::{chain_from_args, decode_digest_hex, decode_hash_hex};
use crate::rpcclient::parse_rpc_addr;
use crate::secret::read_secret;

fn parse_prune(text: &str) -> Result<PruneMode, CliError> {
    if text == "archive" {
        return Ok(PruneMode::Archive);
    }
    if let Some(keep) = text.strip_prefix("proofs:") {
        let keep = keep
            .parse::<u64>()
            .map_err(|_| CliError::usage("--prune proofs:<keep_blocks> expects an integer"))?;
        return Ok(PruneMode::Proofs { keep_blocks: keep });
    }
    if let Some(keep) = text.strip_prefix("consensus:") {
        let keep = keep
            .parse::<u64>()
            .map_err(|_| CliError::usage("--prune consensus:<keep_blocks> expects an integer"))?;
        return Ok(PruneMode::Consensus { keep_blocks: keep });
    }
    Err(CliError::usage(
        "--prune must be archive, proofs:<n> or consensus:<n>",
    ))
}

fn words4(value: &Value, name: &str) -> Result<[u32; 4], CliError> {
    let array = value
        .as_array()
        .ok_or_else(|| CliError::usage(format!("--stratum-payout {name} must be an array of 4 words")))?;
    if array.len() != 4 {
        return Err(CliError::usage(format!(
            "--stratum-payout {name} must contain 4 words"
        )));
    }
    let mut out = [0u32; 4];
    for (index, entry) in array.iter().enumerate() {
        out[index] = entry
            .as_u64()
            .and_then(|word| u32::try_from(word).ok())
            .ok_or_else(|| CliError::usage(format!("--stratum-payout {name}[{index}] is not a u32")))?;
    }
    Ok(out)
}

fn parse_payout(text: &str) -> Result<CoinbaseOutputV1, CliError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|_| CliError::usage("--stratum-payout must be JSON {value,pk,rho,rcm}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| CliError::usage("--stratum-payout must be a JSON object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "value" | "pk" | "rho" | "rcm") {
            return Err(CliError::usage(format!(
                "unknown --stratum-payout field '{key}'"
            )));
        }
    }
    let value = object
        .get("value")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::usage("--stratum-payout requires integer value"))?;
    let pk: DigestV1 = decode_digest_hex(
        object
            .get("pk")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::usage("--stratum-payout requires pk (48-byte hex)"))?,
    )
    .map_err(|error| CliError::usage(format!("--stratum-payout pk: {error}")))?;
    let rho = words4(
        object
            .get("rho")
            .ok_or_else(|| CliError::usage("--stratum-payout requires rho"))?,
        "rho",
    )?;
    let rcm = words4(
        object
            .get("rcm")
            .ok_or_else(|| CliError::usage("--stratum-payout requires rcm"))?,
        "rcm",
    )?;
    Ok(CoinbaseOutputV1 {
        value,
        pk,
        rho,
        rcm,
    })
}

fn token_from_args(args: &Args, prefix: &str) -> Result<Option<Arc<BearerToken>>, CliError> {
    // prefix is "rpc-token" or "stratum-token"
    let source = format!("{prefix}-source");
    let file = format!("{prefix}-file");
    let env = format!("{prefix}-env");
    let stdin = format!("{prefix}-stdin");
    let bytes = read_secret(
        args,
        &source,
        &file,
        &env,
        &stdin,
        &format!("{prefix} value"),
        None,
    )?;
    match bytes {
        Some(bytes) => {
            let token = BearerToken::from_bytes(bytes.as_slice())
                .map_err(|_| CliError::usage(format!("--{source} must provide 32..=1024 bytes")))?;
            Ok(Some(Arc::new(token)))
        }
        None => Ok(None),
    }
}

pub fn run(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "db",
        "network",
        "chain-name",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
        "rpc-bind",
        "rpc-token-source",
        "rpc-token-file",
        "rpc-token-env",
        "rpc-token-stdin",
        "allow-non-loopback-rpc",
        "stratum-bind",
        "stratum-payout",
        "stratum-share-multiplier",
        "stratum-token-source",
        "stratum-token-file",
        "stratum-token-env",
        "stratum-token-stdin",
        "allow-non-loopback-stratum",
        "p2p-listen",
        "peer",
        "p2p-max-peers",
        "prune",
        "expected-genesis-id",
        "expected-empty-state-root",
    ])?;
    args.ensure_no_positionals()?;
    if args.flag("help") {
        print_help();
        return Ok(0);
    }
    let chain = chain_from_args(args)?;
    let db_path = PathBuf::from(args.req("db")?);
    let chain_name = args
        .opt("chain-name")
        .unwrap_or(&chain.network)
        .to_string();
    let prune = parse_prune(args.opt("prune").unwrap_or("archive"))?;
    let expected_empty_state_root = args
        .opt("expected-empty-state-root")
        .map(decode_hash_hex)
        .transpose()?;
    let expected_genesis_id = args
        .opt("expected-genesis-id")
        .map(decode_hash_hex)
        .transpose()?;
    let genesis_time = match args.opt("genesis-time").or_else(|| args.opt("timestamp")) {
        Some(text) => Some(
            text.parse::<u64>()
                .map_err(|_| CliError::usage("--genesis-time must be an unsigned u64 unix time"))?,
        ),
        None => Some(gram_pow::GENESIS_TIME),
    };

    let rpc_bind = parse_rpc_addr(args.opt("rpc-bind").unwrap_or("127.0.0.1:8545"))?;
    let rpc_token = token_from_args(args, "rpc-token")?;
    let allow_non_loopback_rpc = args.flag("allow-non-loopback-rpc");
    let mut rpc = RpcConfig::default();
    rpc.bind_addr = rpc_bind;
    rpc.allow_non_loopback = allow_non_loopback_rpc;
    rpc.bearer_token = rpc_token;

    let stratum = match args.opt("stratum-bind") {
        None => None,
        Some(text) => {
            let bind = parse_rpc_addr(text)?;
            let mut payouts = Vec::new();
            for raw in args.all("stratum-payout") {
                payouts.push(parse_payout(raw)?);
            }
            if payouts.is_empty() {
                return Err(CliError::usage(
                    "--stratum-bind requires at least one --stratum-payout JSON object",
                ));
            }
            let mut config = StratumConfig::loopback(0, payouts);
            config.bind_addr = bind;
            config.allow_non_loopback = args.flag("allow-non-loopback-stratum");
            if let Some(multiplier) = args.opt("stratum-share-multiplier") {
                config.share_target_multiplier = multiplier
                    .parse::<u64>()
                    .map_err(|_| CliError::usage("--stratum-share-multiplier must be an integer"))?;
            }
            config.bearer_token = token_from_args(args, "stratum-token")?;
            Some(config)
        }
    };

    let mut config = NodeV1Config::new(chain_name, chain.chain_id, &db_path);
    config.prune_mode = prune;
    config.expected_empty_state_root = expected_empty_state_root;
    config.expected_genesis_id = expected_genesis_id;
    config.genesis_time = genesis_time;
    config.rpc = rpc;
    config.stratum = stratum;

    let p2p_listen = args
        .opt("p2p-listen")
        .map(parse_rpc_addr)
        .transpose()?;
    let mut peers: Vec<SocketAddr> = Vec::new();
    for raw in args.all("peer") {
        peers.push(parse_rpc_addr(raw)?);
    }
    if p2p_listen.is_some() || !peers.is_empty() {
        // P2pConfig needs the exact genesis header. Open storage once (this
        // also mines the deterministic genesis if the DB is fresh), read the
        // header, then close it before NodeV1::open reopens the database.
        let storage_result = match expected_genesis_id {
            Some(expected) => gram_storage::Storage::open_pinned_with_prune(
                &db_path,
                chain.chain_id,
                expected_empty_state_root,
                prune,
                expected,
            ),
            None => gram_storage::Storage::open_with_prune(
                &db_path,
                chain.chain_id,
                expected_empty_state_root,
                prune,
            ),
        };
        let mut pre = storage_result
            .map_err(|error| CliError::runtime(format!("storage: {error}")))?;
        if !pre
            .initialized()
            .map_err(|error| CliError::runtime(format!("storage: {error}")))?
        {
            let time = genesis_time.ok_or_else(|| {
                CliError::usage("P2P requires genesis_time when the database is uninitialized")
            })?;
            pre.mine_genesis_once(time)
                .map_err(|error| CliError::runtime(format!("genesis mining: {error}")))?;
        }
        let header = pre
            .genesis_header()
            .map_err(|error| CliError::runtime(format!("genesis header: {error}")))?;
        drop(pre);
        let mut p2p = P2pConfig::new(chain.chain_id, header.encode());
        p2p.listen = p2p_listen;
        p2p.seeds = peers;
        if let Some(max_peers) = args.opt("p2p-max-peers") {
            p2p.max_peers = max_peers
                .parse::<usize>()
                .map_err(|_| CliError::usage("--p2p-max-peers must be an integer"))?;
        }
        config.p2p = Some(p2p);
    }

    config
        .validate()
        .map_err(|error| CliError::runtime(format!("node config: {error}")))?;

    let mut node = NodeV1::open(config, Arc::new(SystemClock))
        .map_err(|error| CliError::runtime(format!("node open: {error}")))?;
    node.start()
        .map_err(|error| CliError::runtime(format!("node start: {error}")))?;

    println!("gram-cli-v1 node: chain_id={}", chain.chain_id_hex());
    println!("db: {}", db_path.display());
    if let Some(addr) = node.local_rpc_addr() {
        println!("rpc: http://{addr}");
    }
    if let Some(addr) = node.local_stratum_addr() {
        println!("stratum: {addr}");
    }
    if let Some(addr) = node.local_p2p_addr() {
        println!("p2p: {addr}");
    }
    println!("shutdown: Ctrl+C or SIGTERM");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    if let Err(error) = ctrlc::set_handler(move || {
        stop_flag.store(true, Ordering::SeqCst);
    }) {
        let _ = node.shutdown();
        return Err(CliError::runtime(format!(
            "cannot install signal handler: {error}"
        )));
    }
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("shutdown signal received; stopping node");
    node.shutdown()
        .map_err(|error| CliError::runtime(format!("node shutdown: {error}")))?;
    Ok(0)
}

fn print_help() {
    println!("gram-cli-v1 node --db PATH [options]");
    println!();
    println!("Runs the strict pool_v1 NodeV1 (storage + mempool + JSON-RPC + optional P2P/Stratum).");
    println!("Chain identity: --network/--timestamp/--anchor-source or --chain-id HEX.");
    println!("  --rpc-bind ADDR                  default 127.0.0.1:8545");
    println!("  --rpc-token-file PATH            bearer token file (32..=1024 bytes);");
    println!("                                   alternatives: --rpc-token-source file:PATH|env:VAR|prompt|stdin,");
    println!("                                   --rpc-token-env VAR, --rpc-token-stdin");
    println!("  --stratum-bind ADDR              enable Stratum; requires --stratum-payout JSON");
    println!("  --p2p-listen ADDR / --peer ADDR  enable P2P (genesis header derived from storage)");
    println!("  --prune archive|proofs:N|consensus:N");
    println!("  --genesis-time UNIX              genesis timestamp (default 1798761600 / --timestamp)");
    println!("  --expected-genesis-id HEX        pin the stored genesis block id");
}
