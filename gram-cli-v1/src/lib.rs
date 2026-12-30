#![forbid(unsafe_code)]
//! Phase V1-6 unified `pool_v1` operator CLI.
//!
//! Pure library surface plus the `gram-cli-v1` binary. Secret values are never
//! accepted on argv; see [`args::reject_secret_flags`]. The crate contains no
//! the forbidden-code attribute and composes only frozen V1 crates (plus ratatui/crossterm for the
//! dashboard).

pub mod args;
pub mod error;
pub mod genesis;
pub mod miner;
pub mod node;
pub mod public_rpc;
pub mod rpcclient;
pub mod secret;
pub mod tui;
pub mod wallet;

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use args::Args;
use error::CliError;

const VERSION: &str = "gram-cli-v1 0.1.0 (pool_v1 operator CLI)";

/// Run the CLI with arguments excluding argv[0]. Returns the process exit code.
pub fn run_from<I>(args: I) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    let raw: Vec<String> = args
        .into_iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();
    match dispatch(&raw) {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "gram-cli-v1: {error}");
            error.exit_code
        }
    }
}

fn dispatch(raw: &[String]) -> Result<i32, CliError> {
    args::reject_secret_flags(raw)?;
    let Some(command) = raw.first().map(String::as_str) else {
        print_help();
        return Ok(0);
    };
    let rest = &raw[1..];
    match command {
        "--version" | "-V" | "version" => {
            println!("{VERSION}");
            Ok(0)
        }
        "--help" | "-h" | "help" => {
            if let Some(sub) = rest.first() {
                match sub.as_str() {
                    "wallet" => return wallet::run(&["--help".to_string()]),
                    "genesis" => return genesis_help(),
                    "tui" => return tui_help(),
                    "token" => return token_help(),
                    "node" => return node::run(&Args::parse(rest, &["help"])?),
                    "miner" => return miner::run(&["--help".to_string()]),
                    _ => {}
                }
            }
            print_help();
            Ok(0)
        }
        "node" => {
            let args = Args::parse(
                rest,
                &[
                    "help",
                    "allow-non-loopback-rpc",
                    "allow-non-loopback-stratum",
                    "rpc-token-stdin",
                    "stratum-token-stdin",
                    "public-wallet-rpc-token-stdin",
                    "public-wallet-rpc-trust-forwarded-for",
                ],
            )?;
            node::run(&args)
        }
        "wallet" => wallet::run(rest),
        "miner" => miner::run(rest),
        "genesis" => run_genesis(rest),
        "tui" => {
            let args = Args::parse(rest, &["help", "once", "token-stdin"])?;
            if args.flag("help") {
                tui_help()
            } else {
                tui::run(&args)
            }
        }
        "token" => run_token(rest),
        other => Err(CliError::usage(format!(
            "unknown command '{}' (try: gram-cli-v1 --help)",
            if other.len() > 32 { "<argument>" } else { other }
        ))),
    }
}

fn print_help() {
    println!("{VERSION}");
    println!();
    println!("USAGE:");
    println!("  gram-cli-v1 <command> [options]");
    println!();
    println!("COMMANDS:");
    println!("  node       run the strict NodeV1 (storage, mempool, RPC, P2P, Stratum)");
    println!("  wallet     encrypted wallet, RPC-only sync/send, payment proofs, cold signing");
    println!("  miner      transparent launcher for the standalone gram-miner executable");
    println!("  genesis    fair-launch zero-premine genesis generate/verify");
    println!("  tui        ratatui/crossterm dashboard (live, --once, --snapshot WxH)");
    println!("  token      generate / validate a 64-hex loopback RPC bearer token file");
    println!("  help       show this text or `help <command>`");
    println!();
    println!("SECRET HYGIENE:");
    println!("  Secret values are never accepted on argv: --password, --password=...,");
    println!("  --mnemonic, --token, --seed, --passphrase, --sk and similar flags are");
    println!("  rejected before command dispatch. Use:");
    println!("    --password-source file:PATH|env:VAR|prompt|stdin");
    println!("    --mnemonic-source file:PATH|env:VAR|prompt|stdin");
    println!("    --token-source    file:PATH|env:VAR|prompt|stdin");
    println!("    (aliases --password-file/--password-env/--password-stdin, etc.)");
    println!("  Generated wallet files, key sidecars, watch descriptors, signed bundles and");
    println!("  token files are created with Unix mode 0600. Wallets are encrypted with");
    println!("  the production Argon2id+AES-256-GCM envelope from gram-wallet.");
    println!();
    println!("CHAIN BINDING:");
    println!("  --network NAME --timestamp UNIX --anchor-source mainnet|HEXSEED|file:PATH");
    println!("  or --chain-id 128-HEX. Defaults: gram-mainnet-v0, 1798761600, mainnet.");
}

fn genesis_help() -> Result<i32, CliError> {
    println!("gram-cli-v1 genesis <generate|verify> [options]");
    println!();
    println!("generate --network NAME --timestamp UNIX --anchor-source SRC [--out FILE]");
    println!("  Derives chain_id/g_pool1 with gram-pow, mines the deterministic least-nonce");
    println!("  genesis at MAX_TARGET and writes a zero-premine GenesisConfig + Block0 artifact");
    println!("  with a sha256 commitment. Without --out the JSON is printed to stdout.");
    println!();
    println!("verify --file FILE [--structure-only]");
    println!("  Default: checks fields, zero premine, MAX_TARGET, g_pool1, sha256 and re-runs");
    println!("  the least-nonce genesis search. --structure-only checks everything except the");
    println!("  deterministic nonce re-mine (one PoW check for the stated nonce only).");
    println!("  Any premine, coinbase output, transaction, non-MAX_TARGET or field mismatch");
    println!("  is rejected.");
    Ok(0)
}

fn run_genesis(raw: &[String]) -> Result<i32, CliError> {
    let Some(command) = raw.first().map(String::as_str) else {
        return genesis_help();
    };
    if matches!(command, "--help" | "-h" | "help") {
        return genesis_help();
    }
    let rest = &raw[1..];
    match command {
        "generate" => {
            let args = Args::parse(rest, &["help"])?;
            if args.flag("help") {
                return genesis_help();
            }
            args.ensure_known(&[
                "network",
                "timestamp",
                "genesis-time",
                "anchor-source",
                "out",
            ])?;
            args.ensure_no_positionals()?;
            let network = args.opt("network").unwrap_or(gram_pow::GENESIS_NETWORK_NAME);
            let timestamp = match args.opt("timestamp").or_else(|| args.opt("genesis-time")) {
                Some(text) => text
                    .parse::<u64>()
                    .map_err(|_| CliError::usage("--timestamp must be an unsigned u64"))?,
                None => gram_pow::GENESIS_TIME,
            };
            let anchor_source = args.opt("anchor-source").unwrap_or("mainnet");
            eprintln!("mining deterministic genesis at MAX_TARGET (Argon2d)...");
            let artifact = genesis::generate(anchor_source, network, timestamp)?;
            if let Some(out) = args.opt("out") {
                secret::write_json_0600(Path::new(out), &artifact, false)?;
                println!("genesis_file: {out}");
                println!("network: {network}");
                println!("timestamp: {timestamp}");
                println!("anchor_source: {anchor_source}");
                println!("chain_id: {}", artifact.config.chain_id_hex);
                println!("g_pool1: {}", artifact.config.g_pool1_hex);
                println!("block_id: {}", artifact.block0.block_id_hex);
                println!("nonce: {}", artifact.block0.nonce);
                println!("premine_atoms: {}", artifact.config.premine_atoms);
                println!("sha256: {}", artifact.sha256);
            } else {
                println!("{}", serde_json::to_string_pretty(&artifact)?);
            }
            Ok(0)
        }
        "verify" => {
            let args = Args::parse(rest, &["help", "structure-only"])?;
            if args.flag("help") {
                return genesis_help();
            }
            args.ensure_known(&["file", "in"])?;
            args.ensure_no_positionals()?;
            let path = args.opt("file").or_else(|| args.opt("in")).unwrap_or("-");
            let bytes = if path == "-" {
                secret::read_stdin_limited(4 * 1024 * 1024)?
            } else {
                secret::read_file_limited(Path::new(path), 4 * 1024 * 1024)?
            };
            let artifact = genesis::parse_artifact(&bytes)?;
            if args.flag("structure-only") {
                genesis::verify_structure(&artifact)?;
            } else {
                genesis::verify_full(&artifact)?;
            }
            println!("valid: true");
            println!(
                "verification: {}",
                if args.flag("structure-only") {
                    "structure (including one PoW check; least-nonce not re-mined)"
                } else {
                    "full (structure + deterministic least-nonce PoW)"
                }
            );
            println!("network: {}", artifact.config.network);
            println!("timestamp: {}", artifact.config.timestamp);
            println!("anchor_source: {}", artifact.config.anchor_source);
            println!("chain_id: {}", artifact.config.chain_id_hex);
            println!("g_pool1: {}", artifact.config.g_pool1_hex);
            println!("block_id: {}", artifact.block0.block_id_hex);
            println!("nonce: {}", artifact.block0.nonce);
            println!("premine_atoms: {}", artifact.config.premine_atoms);
            println!("coinbase_outputs: {}", artifact.block0.coinbase_outputs);
            println!("sha256: {}", artifact.sha256);
            Ok(0)
        }
        other => Err(CliError::usage(format!(
            "unknown genesis command '{other}' (try: gram-cli-v1 genesis --help)"
        ))),
    }
}

fn token_help() -> Result<i32, CliError> {
    println!("gram-cli-v1 token <generate|check> [options]");
    println!();
    println!("generate --out FILE [--force]");
    println!("  Writes 32 bytes from the OS CSPRNG as 64 lowercase hex characters into a");
    println!("  new 0600 file. The token value is never printed.");
    println!();
    println!("check (--token-source file:PATH|env:VAR|prompt|stdin | --token-file PATH ...)");
    println!("  Validates the token length (32..=1024 bytes) without printing it.");
    Ok(0)
}

fn run_token(raw: &[String]) -> Result<i32, CliError> {
    let Some(command) = raw.first().map(String::as_str) else {
        return token_help();
    };
    if matches!(command, "--help" | "-h" | "help") {
        return token_help();
    }
    let rest = &raw[1..];
    match command {
        "generate" => {
            let args = Args::parse(rest, &["help", "force"])?;
            if args.flag("help") {
                return token_help();
            }
            args.ensure_known(&["out"])?;
            args.ensure_no_positionals()?;
            let out = Path::new(args.req("out")?);
            let bytes = secret::random_array::<32>()?;
            let token = hex::encode(bytes);
            let mut token = zeroize::Zeroizing::new(token.into_bytes());
            token.push(b'\n');
            secret::write_file_0600(out, &token, args.flag("force"))?;
            println!("token_file: {}", out.display());
            println!("token_bytes: 64 hex characters (32 random bytes)");
            println!("note: the token value is not displayed; pass its path with --rpc-token-file or --token-file");
            Ok(0)
        }
        "check" => {
            let args = Args::parse(rest, &["help", "token-stdin"])?;
            if args.flag("help") {
                return token_help();
            }
            args.ensure_known(&[
                "token-source",
                "token-file",
                "token-env",
                "token-stdin",
            ])?;
            args.ensure_no_positionals()?;
            let token = secret::read_secret(
                &args,
                "token-source",
                "token-file",
                "token-env",
                "token-stdin",
                "token",
                Some("prompt"),
            )?
            .ok_or_else(|| CliError::usage("missing token source"))?;
            gram_rpc::BearerToken::from_bytes(token.as_slice())
                .map_err(|_| CliError::runtime("token length must be 32..=1024 bytes"))?;
            println!("valid: true");
            println!("token_bytes: {}", token.len());
            println!("note: token value not displayed");
            Ok(0)
        }
        other => Err(CliError::usage(format!(
            "unknown token command '{other}' (try: gram-cli-v1 token --help)"
        ))),
    }
}

fn tui_help() -> Result<i32, CliError> {
    println!("gram-cli-v1 tui [options]");
    println!();
    println!("  --rpc HOST:PORT            local node RPC (default 127.0.0.1:8545)");
    println!("  --token-file PATH          optional bearer token source (or --token-source ...)");
    println!("  --miner-stats-file PATH    optional JSON {{hashrate_hps,shares_accepted,");
    println!("                             shares_rejected,blocks_found,threads}}");
    println!("  --once                     print one deterministic dashboard and exit");
    println!("  --snapshot WxH             print one dashboard at exactly WxH and exit");
    println!("  --width W --height H       live/snapshot size override (default 80x24)");
    println!("  --poll-ms N                live key-poll interval (default 250)");
    println!();
    println!("Live panels: chain/sync, network/mempool, miner H/s + shares + blocks, activity.");
    println!("Keys: q or Ctrl+C quit; r refresh. The terminal is restored on normal exit, error");
    println!("and panic (raw mode off, alternate screen left, cursor shown).");
    println!("Library: tui::render_dashboard_to_string(&DashboardSnapshot, width, height).");
    Ok(0)
}
