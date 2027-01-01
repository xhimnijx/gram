#![forbid(unsafe_code)]
//! `miner` subcommand: a thin, transparent launcher for the standalone
//! `gram-miner` executable. All miner flags (`solo`, `stratum`, `threads`,
//! `payout`, `backend`, `benchmark`, ...) are passed through unchanged so the
//! miner remains the single source of truth for its own option surface.

use std::path::PathBuf;
use std::process::Command;

use crate::error::CliError;
use crate::node::MAINNET_PRELAUNCH_LOCK_MESSAGE;

fn reject_mainnet_payout(args: &[String]) -> Result<(), CliError> {
    let mut i = 0usize;
    while i < args.len() {
        let token = args[i].as_str();
        let value = if token == "--payout" {
            i += 1;
            args.get(i).map(String::as_str)
        } else {
            token.strip_prefix("--payout=")
        };
        if let Some(addr) = value {
            let trimmed = addr.trim().to_ascii_lowercase();
            // Reject Bech32 mainnet payout addresses (`gram1...`) pre-launch;
            // testnet (`tgram1...`) and regtest (`rgram1...`) remain enabled.
            if trimmed.starts_with("gram1") {
                return Err(CliError::usage(MAINNET_PRELAUNCH_LOCK_MESSAGE));
            }
        }
        i += 1;
    }
    Ok(())
}

fn default_miner_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("GRAM_MINER_BIN") {
        return PathBuf::from(path);
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let candidate = dir.join(if cfg!(windows) {
                "gram-miner.exe"
            } else {
                "gram-miner"
            });
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(if cfg!(windows) {
        "gram-miner.exe"
    } else {
        "gram-miner"
    })
}

/// Extract `--miner-bin PATH` (or `--miner-bin=PATH`) from the passthrough
/// arguments. The remaining arguments are handed to gram-miner verbatim.
fn extract_miner_bin(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), CliError> {
    let mut binary = None;
    let mut passthrough = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let token = &args[index];
        if token == "--miner-bin" {
            let Some(value) = args.get(index + 1) else {
                return Err(CliError::usage("--miner-bin requires a path"));
            };
            binary = Some(PathBuf::from(value));
            index += 2;
            continue;
        }
        if let Some(value) = token.strip_prefix("--miner-bin=") {
            if value.is_empty() {
                return Err(CliError::usage("--miner-bin requires a path"));
            }
            binary = Some(PathBuf::from(value));
            index += 1;
            continue;
        }
        passthrough.push(token.clone());
        index += 1;
    }
    Ok((binary, passthrough))
}

pub fn run(raw: &[String]) -> Result<i32, CliError> {
    let (explicit, passthrough) = extract_miner_bin(raw)?;
    if passthrough.is_empty() || matches!(passthrough[0].as_str(), "--help" | "-h") {
        println!("gram-cli-v1 miner [--miner-bin PATH] <gram-miner arguments...>");
        println!();
        println!("Thin exec adapter for the standalone gram-miner binary:");
        println!("  gram-cli-v1 miner solo --rpc 127.0.0.1:8545 --payout <address> --threads 4");
        println!("  gram-cli-v1 miner stratum --stratum 127.0.0.1:3333 --payout <address>");
        println!("  gram-cli-v1 miner benchmark --backend cpu --threads 4");
        println!("  gram-cli-v1 miner --miner-bin /path/to/gram-miner <arguments...>");
        println!();
        println!("All miner options are passed through verbatim. The binary is resolved");
        println!("from --miner-bin, GRAM_MINER_BIN, the directory containing this CLI, then PATH.");
        println!("Secrets in argv are rejected before this adapter is reached; use the");
        println!("miner's own file/environment token options (e.g. --stratum-token-file).");
        return Ok(0);
    }
    reject_mainnet_payout(&passthrough)?;
    let binary = explicit.unwrap_or_else(default_miner_binary);
    let status = Command::new(&binary)
        .args(&passthrough)
        .status()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                CliError::runtime(format!(
                    "gram-miner executable '{}' was not found; build it with `cargo build --release -p gram-miner` or pass --miner-bin PATH",
                    binary.display()
                ))
            } else {
                CliError::runtime(format!(
                    "cannot execute gram-miner '{}': {error}",
                    binary.display()
                ))
            }
        })?;
    Ok(status.code().unwrap_or(1))
}

/// Kept for library callers that want to inspect the adapter without running
/// it. The miner crate remains a runtime dependency by binary name only.
pub fn launcher_help() -> &'static str {
    "miner: pass-through to gram-miner (solo, stratum, threads, payout, backend, benchmark)"
}
