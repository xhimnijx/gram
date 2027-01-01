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
use crate::genesis::{chain_from_args, decode_digest_hex, decode_hash_hex, ChainSpec};
use crate::public_rpc::{
    non_loopback_warning, PublicWalletRpcConfig, PublicWalletRpcHandle, PublicWalletRpcToken,
};
use crate::rpcclient::parse_rpc_addr;
use crate::secret::read_secret;

/// Pre-launch Mainnet lockout message enforced until the Jan 16, 2027 v1.0.0 release.
pub const MAINNET_PRELAUNCH_LOCK_MESSAGE: &str =
    "Mainnet is locked until the January 16, 2027 Bitcoin-anchored genesis release (v1.0.0). Please use Testnet or Regtest.";

fn is_mainnet_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "mainnet" || lower.starts_with("gram-mainnet")
}

/// Refuse starting `gram-cli-v1 node` against Mainnet (explicit `--network mainnet`,
/// `--network gram-mainnet-v0`, `--chain-name mainnet`, implicit mainnet default with
/// neither `--network` nor `--chain-id`, or the placeholder mainnet `--chain-id`).
pub fn check_node_prelaunch_lock(args: &Args, chain: &ChainSpec) -> Result<(), CliError> {
    if let Some(net) = args.opt("network") {
        if is_mainnet_name(net) {
            return Err(CliError::usage(MAINNET_PRELAUNCH_LOCK_MESSAGE));
        }
    } else if args.opt("chain-id").is_none() {
        // Without --network or --chain-id, chain_from_args falls back to placeholder mainnet.
        return Err(CliError::usage(MAINNET_PRELAUNCH_LOCK_MESSAGE));
    }

    if let Some(cname) = args.opt("chain-name") {
        if is_mainnet_name(cname) {
            return Err(CliError::usage(MAINNET_PRELAUNCH_LOCK_MESSAGE));
        }
    }

    let placeholder_at_default = gram_pow::mainnet_chain_id(gram_pow::GENESIS_TIME).ok();
    let placeholder_at_ts = gram_pow::mainnet_chain_id(chain.timestamp).ok();
    if placeholder_at_default == Some(chain.chain_id) || placeholder_at_ts == Some(chain.chain_id) {
        return Err(CliError::usage(MAINNET_PRELAUNCH_LOCK_MESSAGE));
    }
    Ok(())
}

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

fn public_token_from_args(
    args: &Args,
) -> Result<Option<Arc<PublicWalletRpcToken>>, CliError> {
    if args.opt("public-wallet-rpc-token-file").is_some()
        && args.flag("public-wallet-rpc-token-stdin")
    {
        return Err(CliError::usage(
            "choose only one of --public-wallet-rpc-token-file or --public-wallet-rpc-token-stdin",
        ));
    }
    // The public token is accepted only from a file or stdin. The
    // `*-source`/`*-env` option names below are not registered in
    // `ensure_known`, so they can never reach this call.
    let bytes = read_secret(
        args,
        "public-wallet-rpc-token-source",
        "public-wallet-rpc-token-file",
        "public-wallet-rpc-token-env",
        "public-wallet-rpc-token-stdin",
        "public wallet RPC token",
        None,
    )?;
    match bytes {
        Some(bytes) => {
            let token = PublicWalletRpcToken::from_bytes(bytes.as_slice()).map_err(|_| {
                CliError::usage(
                    "public wallet RPC token must be 32..=1024 bytes (from --public-wallet-rpc-token-file or --public-wallet-rpc-token-stdin)",
                )
            })?;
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
        "public-wallet-rpc-bind",
        "public-wallet-rpc-token-file",
        "public-wallet-rpc-token-stdin",
        "public-wallet-rpc-trust-forwarded-for",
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
    check_node_prelaunch_lock(args, &chain)?;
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
    let public_bind = args
        .opt("public-wallet-rpc-bind")
        .map(parse_rpc_addr)
        .transpose()?;
    let public_token_file = args.opt("public-wallet-rpc-token-file").is_some();
    let public_token_stdin = args.flag("public-wallet-rpc-token-stdin");
    let public_trust_forwarded_for = args.flag("public-wallet-rpc-trust-forwarded-for");
    if public_bind.is_none() {
        if public_token_file || public_token_stdin {
            return Err(CliError::usage(
                "--public-wallet-rpc-token-file and --public-wallet-rpc-token-stdin require --public-wallet-rpc-bind",
            ));
        }
        if public_trust_forwarded_for {
            return Err(CliError::usage(
                "--public-wallet-rpc-trust-forwarded-for requires --public-wallet-rpc-bind",
            ));
        }
    }
    if public_bind.is_some() && !rpc_bind.ip().is_loopback() {
        return Err(CliError::usage(
            "--public-wallet-rpc-bind requires --rpc-bind to be a loopback address (for example 127.0.0.1:8545)",
        ));
    }
    let public_token = if public_bind.is_some() {
        public_token_from_args(args)?
    } else {
        None
    };
    let mut rpc_token = token_from_args(args, "rpc-token")?;
    if public_bind.is_some() && rpc_token.is_none() {
        // The public gateway needs an authenticated admin RPC. If the operator
        // did not configure an RPC token, generate one internally for this
        // process and never print it.
        let generated = BearerToken::generate()
            .map_err(|_| CliError::runtime("cannot generate internal RPC bearer token"))?;
        rpc_token = Some(Arc::new(generated));
    }
    let gateway_admin_token = if public_bind.is_some() {
        Some(rpc_token.clone().ok_or_else(|| {
            CliError::runtime("public wallet RPC requires an internal RPC bearer token")
        })?)
    } else {
        None
    };
    if let (Some(public), Some(admin)) = (public_token.as_ref(), rpc_token.as_ref()) {
        if public.matches_bearer(admin.as_ref()) {
            return Err(CliError::usage(
                "public wallet RPC token must be distinct from the internal RPC admin token",
            ));
        }
    }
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
    let mut public_gateway: Option<PublicWalletRpcHandle> = match public_bind {
        Some(bind_addr) => {
            let admin_token = match gateway_admin_token {
                Some(token) => token,
                None => {
                    let _ = node.shutdown();
                    return Err(CliError::runtime(
                        "public wallet RPC requires an internal RPC bearer token",
                    ));
                }
            };
            let backend_rpc = match node.local_rpc_addr() {
                Some(addr) => addr,
                None => {
                    let _ = node.shutdown();
                    return Err(CliError::runtime(
                        "public wallet RPC requires a listening node RPC server",
                    ));
                }
            };
            let mut config = PublicWalletRpcConfig::new(bind_addr, backend_rpc, admin_token);
            config.public_token = public_token;
            config.trust_forwarded_for = public_trust_forwarded_for;
            match PublicWalletRpcHandle::start(config) {
                Ok(handle) => {
                    let addr = handle.local_addr();
                    println!("public wallet rpc: http://{addr}");
                    if let Some(warning) = non_loopback_warning(addr) {
                        eprintln!("{warning}");
                    }
                    Some(handle)
                }
                Err(error) => {
                    let _ = node.shutdown();
                    return Err(CliError::runtime(format!("public wallet rpc: {error}")));
                }
            }
        }
        None => None,
    };
    println!("shutdown: Ctrl+C or SIGTERM");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    if let Err(error) = ctrlc::set_handler(move || {
        stop_flag.store(true, Ordering::SeqCst);
    }) {
        if let Some(mut gateway) = public_gateway.take() {
            gateway.shutdown();
        }
        let _ = node.shutdown();
        return Err(CliError::runtime(format!(
            "cannot install signal handler: {error}"
        )));
    }
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("shutdown signal received; stopping node");
    if let Some(mut gateway) = public_gateway.take() {
        gateway.shutdown();
    }
    node.shutdown()
        .map_err(|error| CliError::runtime(format!("node shutdown: {error}")))?;
    Ok(0)
}

fn print_help() {
    println!("gram-cli-v1 node --db PATH [options]");
    println!();
    println!("Runs the strict pool_v1 NodeV1 (storage + mempool + JSON-RPC + optional P2P/Stratum).");
    println!("Chain identity: --network gram-testnet-v0|gram-regtest-v0 (or --chain-id HEX).");
    println!("Note: Mainnet is locked until the January 16, 2027 Bitcoin-anchored genesis release (v1.0.0).");
    println!("  --rpc-bind ADDR                  default 127.0.0.1:8545");
    println!("  --rpc-token-file PATH            bearer token file (32..=1024 bytes);");
    println!("                                   alternatives: --rpc-token-source file:PATH|env:VAR|prompt|stdin,");
    println!("                                   --rpc-token-env VAR, --rpc-token-stdin");
    println!("  --public-wallet-rpc-bind ADDR    opt-in read-only public wallet RPC gateway");
    println!("                                   (requires loopback --rpc-bind; plain HTTP only)");
    println!("  --public-wallet-rpc-token-file PATH | --public-wallet-rpc-token-stdin");
    println!("                                   optional independent public bearer token (32..=1024 bytes)");
    println!("  --public-wallet-rpc-trust-forwarded-for");
    println!("                                   rate-limit by leftmost X-Forwarded-For (trusted proxy only)");
    println!("                                   If no RPC token is configured, an internal admin token is");
    println!("                                   generated automatically and never printed.");
    println!("                                   Non-loopback public binds: plain HTTP; terminate TLS with");
    println!("                                   Caddy/Nginx or use Cloudflare Tunnel/Tailscale.");
    println!("  --stratum-bind ADDR              enable Stratum; requires --stratum-payout JSON");
    println!("  --p2p-listen ADDR / --peer ADDR  enable P2P (genesis header derived from storage)");
    println!("  --prune archive|proofs:N|consensus:N");
    println!("  --genesis-time UNIX              genesis timestamp (default 1798761600 / --timestamp)");
    println!("  --expected-genesis-id HEX        pin the stored genesis block id");
}
