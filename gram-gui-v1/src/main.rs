#![forbid(unsafe_code)]
//! Entrypoint for the `gram-gui-v1` desktop application.
//!
//! Supported CLI options:
//!   --data-dir PATH                     Override default platform data directory
//!   --network mainnet|testnet|regtest   Override default network on launch
//!   --version, -V                       Print version and exit
//!   --help, -h                          Print usage and exit

use std::path::PathBuf;
use std::process::ExitCode;

use gram_gui_v1::app::{LaunchOptions, APP_VERSION};
use gram_gui_v1::config::{resolve_data_dir, NetworkKind, MAINNET_PRELAUNCH_LOCK_MESSAGE};

fn print_help() {
    println!("{APP_VERSION}");
    println!();
    println!("USAGE:");
    println!("  gram-gui-v1 [options]");
    println!();
    println!("OPTIONS:");
    println!("  --data-dir PATH                    Override GUI config/wallet/node data directory");
    println!("  --network testnet|regtest          Select initial network (default: testnet; mainnet locked until v1.0.0)");
    println!("  --version, -V                      Show version information");
    println!("  --help, -h                         Show this help message");
}

fn parse_launch_options(args: &[String]) -> Result<Option<LaunchOptions>, String> {
    let mut data_dir_override: Option<PathBuf> = None;
    let mut network_override: Option<NetworkKind> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("{APP_VERSION}");
                return Ok(None);
            }
            "--data-dir" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--data-dir requires a directory path".to_string())?;
                data_dir_override = Some(PathBuf::from(value));
                i += 2;
            }
            "--network" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--network requires mainnet, testnet, or regtest".to_string())?;
                let parsed = NetworkKind::parse(value)?;
                if parsed.is_prelaunch_locked() {
                    return Err(MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string());
                }
                network_override = Some(parsed);
                i += 2;
            }
            other => {
                if let Some(value) = other.strip_prefix("--data-dir=") {
                    if value.is_empty() {
                        return Err("--data-dir requires a directory path".to_string());
                    }
                    data_dir_override = Some(PathBuf::from(value));
                    i += 1;
                } else if let Some(value) = other.strip_prefix("--network=") {
                    let parsed = NetworkKind::parse(value)?;
                    if parsed.is_prelaunch_locked() {
                        return Err(MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string());
                    }
                    network_override = Some(parsed);
                    i += 1;
                } else {
                    return Err(format!("unknown argument '{other}' (try --help)"));
                }
            }
        }
    }

    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    Ok(Some(LaunchOptions {
        data_dir,
        network_override,
    }))
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_launch_options(&raw) {
        Ok(Some(opts)) => opts,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gram-gui-v1: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = gram_gui_v1::run_gui(options) {
        eprintln!("gram-gui-v1: GUI error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
