//! `gram-miner` command line: solo JSON-RPC or Stratum/P2Pool.
//!
//! Deliberately dependency-free argument parsing (std only), so the default
//! build adds no CLI framework. Tokens are read from the environment or a
//! token file; there is no command-line option that accepts a token value.

use std::env;
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use gram_miner::solo::{
    SoloConfig, SoloMiner, INITIAL_RETRY_BACKOFF, MAX_RETRY_BACKOFF,
};
use gram_miner::stratum::{StratumConfig, StratumMiner};
use gram_miner::{sleep_interruptible, MinerError, PayoutSpec, SharedMetrics};
use gram_rpc::config::BearerToken;
use zeroize::Zeroizing;

const USAGE: &str = "\
gram-miner — standalone Argon2d v1.3 miner for Gram pool_v1

USAGE:
  gram-miner solo    --rpc <host:port> --payout <ADDR[:ATOMS]>... [OPTIONS]
  gram-miner stratum --pool <host:port> [--worker <name>] [OPTIONS]
  gram-miner --help | --version

SOLO (JSON-RPC):
  --rpc <host:port>        Node JSON-RPC address (http:// prefix accepted; no TLS)
  --payout <ADDR[:ATOMS]>  Repeatable. ADDR is a valid gram1 / tgram1 / rgram1
                           address. ATOMS is an optional decimal amount; payouts
                           without ATOMS split the remaining subsidy+fees evenly.
  --token-file <PATH>      Bearer token file (or env GRAM_MINER_RPC_TOKEN)

STRATUM (JSON lines, gram-rpc StratumServer):
  --pool <host:port>       Pool address (tcp:// prefix accepted)
  --worker <name>          Worker name (default: gram-miner)
  --token-file <PATH>      Authorize password file (or env GRAM_MINER_STRATUM_TOKEN)

COMMON OPTIONS:
  --threads <N>            Worker threads (default: 0 = available parallelism)
  --nonce-batch <N>        Nonces per atomic range claim (default: 64)
  --nonce-start <N>        Advanced: first nonce tried for each template (default: 0)
  --status-ms <N>          Print a JSON status line every N ms (0 = off; default: 5000)
  --io-timeout-ms <N>      Socket timeout in ms (default: 20000 solo, 15000 stratum)
  --help                   Show this help and exit

SOLO-ONLY OPTIONS:
  --tip-poll-ms <N>        Tip poll interval in ms (default: 2000)

STRATUM-ONLY OPTIONS:
  --job-poll-ms <N>        mining.getjob poll interval in ms (default: 2000)
  --request-timeout-ms <N> Per-request timeout in ms (default: 15000)

Tokens are accepted ONLY from --token-file or the environment (32..=1024 bytes);
there is intentionally no --token / --password value option. Tokens are never
printed. Argon2d work always uses frozen gram-pow; the optional `gpu` cargo
feature is an experimental stub (see the crate README).
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gram-miner: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), MinerError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(command) = args.first() else {
        print!("{USAGE}");
        return Ok(());
    };
    match command.as_str() {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }
        "-V" | "--version" | "version" => {
            println!("gram-miner {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "solo" => run_solo(&args[1..]),
        "stratum" => run_stratum(&args[1..]),
        other => Err(MinerError::config(format!(
            "unknown subcommand '{other}' (try --help)"
        ))),
    }
}

/// Tiny flag iterator: `--name value` pairs only.
struct Flags {
    args: Vec<String>,
    at: usize,
}

impl Flags {
    fn new(args: &[String]) -> Self {
        Self {
            args: args.to_vec(),
            at: 0,
        }
    }

    fn next(&mut self) -> Result<Option<(String, String)>, MinerError> {
        let Some(flag) = self.args.get(self.at).cloned() else {
            return Ok(None);
        };
        if flag == "--help" || flag == "-h" {
            print!("{USAGE}");
            std::process::exit(0);
        }
        if !flag.starts_with("--") {
            return Err(MinerError::config(format!(
                "unexpected positional argument '{flag}' (try --help)"
            )));
        }
        let value = self.args.get(self.at + 1).cloned().ok_or_else(|| {
            MinerError::config(format!("option {flag} requires a value"))
        })?;
        self.at += 2;
        Ok(Some((flag, value)))
    }
}

fn parse_u64(value: &str, what: &str) -> Result<u64, MinerError> {
    value
        .parse::<u64>()
        .map_err(|_| MinerError::config(format!("{what}: expected an unsigned integer, got '{value}'")))
}

fn parse_ms(value: &str, what: &str) -> Result<Duration, MinerError> {
    let ms = parse_u64(value, what)?;
    if ms == 0 {
        return Err(MinerError::config(format!("{what} must be greater than zero")));
    }
    Ok(Duration::from_millis(ms))
}

fn parse_endpoint(text: &str, what: &str) -> Result<SocketAddr, MinerError> {
    let mut trimmed = text.trim();
    for scheme in ["http://", "tcp://", "stratum+tcp://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            trimmed = rest;
            break;
        }
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("ssl://") || trimmed.starts_with("stratum+ssl://") {
        return Err(MinerError::config(format!(
            "{what}: TLS is not supported by gram-rpc (use a loopback or SSH tunnel)"
        )));
    }
    let authority = trimmed.split('/').next().unwrap_or(trimmed);
    if authority.is_empty() {
        return Err(MinerError::config(format!("{what}: empty endpoint")));
    }
    let mut resolved = authority
        .to_socket_addrs()
        .map_err(|error| MinerError::config(format!("{what}: cannot resolve '{authority}': {error}")))?;
    resolved
        .next()
        .ok_or_else(|| MinerError::config(format!("{what}: '{authority}' resolved to no address")))
}

fn trim_token_bytes(mut bytes: Vec<u8>) -> Vec<u8> {
    while bytes.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        bytes.pop();
    }
    while bytes.first().is_some_and(|byte| byte.is_ascii_whitespace()) {
        bytes.remove(0);
    }
    bytes
}

/// Load a token from `--token-file` (preferred) or the named environment
/// variable. Returns `None` when neither is set.
fn load_token(
    token_file: Option<&PathBuf>,
    env_var: &str,
) -> Result<Option<Vec<u8>>, MinerError> {
    let raw = if let Some(path) = token_file {
        let bytes = std::fs::read(path).map_err(|error| {
            MinerError::config(format!("cannot read token file {}: {error}", path.display()))
        })?;
        Some(bytes)
    } else {
        match env::var(env_var) {
            Ok(value) => Some(value.into_bytes()),
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(MinerError::config(format!(
                    "{env_var} is not valid UTF-8"
                )))
            }
        }
    };
    match raw {
        None => Ok(None),
        Some(bytes) => {
            let token = trim_token_bytes(bytes);
            if token.len() < 32 || token.len() > 1024 {
                return Err(MinerError::config(
                    "token must be 32..=1024 bytes after trimming whitespace",
                ));
            }
            Ok(Some(token))
        }
    }
}

fn spawn_status(
    metrics: SharedMetrics,
    every: Option<Duration>,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    let every = every?;
    Some(thread::spawn(move || loop {
        if sleep_interruptible(every, &stop) {
            break;
        }
        let snapshot = metrics.snapshot();
        match serde_json::to_string(&snapshot) {
            Ok(json) => {
                println!("status {json}");
                let _ = std::io::stdout().flush();
            }
            Err(_) => {}
        }
    }))
}

fn finish_status(
    stop: &Arc<AtomicBool>,
    status: Option<thread::JoinHandle<()>>,
    metrics: &SharedMetrics,
) {
    stop.store(true, Ordering::Release);
    if let Some(handle) = status {
        let _ = handle.join();
    }
    if let Ok(json) = serde_json::to_string(&metrics.snapshot()) {
        println!("final {json}");
    }
}

fn run_solo(args: &[String]) -> Result<(), MinerError> {
    let mut flags = Flags::new(args);
    let mut endpoint: Option<String> = None;
    let mut payouts: Vec<PayoutSpec> = Vec::new();
    let mut threads = 0usize;
    let mut nonce_batch = gram_miner::DEFAULT_NONCE_BATCH;
    let mut nonce_start = 0u64;
    let mut status_every: Option<Duration> = Some(Duration::from_millis(5000));
    let mut io_timeout = Duration::from_millis(20_000);
    let mut tip_poll = Duration::from_millis(2000);
    let mut token_file: Option<PathBuf> = None;
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--rpc" => endpoint = Some(value),
            "--payout" => payouts.push(PayoutSpec::parse(&value)?),
            "--threads" => {
                threads = usize::try_from(parse_u64(&value, "--threads")?)
                    .map_err(|_| MinerError::config("--threads is too large"))?
            }
            "--nonce-batch" => nonce_batch = parse_u64(&value, "--nonce-batch")?,
            "--nonce-start" => nonce_start = parse_u64(&value, "--nonce-start")?,
            "--status-ms" => {
                let ms = parse_u64(&value, "--status-ms")?;
                status_every = if ms == 0 {
                    None
                } else {
                    Some(Duration::from_millis(ms))
                };
            }
            "--io-timeout-ms" => io_timeout = parse_ms(&value, "--io-timeout-ms")?,
            "--tip-poll-ms" => tip_poll = parse_ms(&value, "--tip-poll-ms")?,
            "--token-file" => token_file = Some(PathBuf::from(value)),
            other => {
                return Err(MinerError::config(format!(
                    "unknown solo option '{other}' (try --help)"
                )))
            }
        }
    }
    let endpoint = endpoint
        .ok_or_else(|| MinerError::config("solo requires --rpc <host:port>"))?;
    if payouts.is_empty() {
        return Err(MinerError::config(
            "solo requires at least one --payout <gram1|tgram1|rgram1 address>",
        ));
    }
    let rpc_addr = parse_endpoint(&endpoint, "--rpc")?;
    let mut config = SoloConfig::new(rpc_addr, payouts);
    config.threads = threads;
    config.nonce_batch = nonce_batch;
    config.nonce_start = nonce_start;
    config.io_timeout = io_timeout;
    config.tip_poll_interval = tip_poll;
    if let Some(token) = load_token(token_file.as_ref(), "GRAM_MINER_RPC_TOKEN")? {
        let bearer = BearerToken::from_bytes(&token)
            .map_err(|error| MinerError::config(format!("bearer token: {error}")))?;
        config.bearer_token = Some(Arc::new(bearer));
    }
    let mut miner = SoloMiner::new(config)?;
    let metrics = miner.metrics();
    let stop = Arc::new(AtomicBool::new(false));
    let status = spawn_status(Arc::clone(&metrics), status_every, Arc::clone(&stop));
    println!(
        "gram-miner {} solo rpc={} threads={} backend={}",
        env!("CARGO_PKG_VERSION"),
        rpc_addr,
        miner.miner().threads(),
        miner.miner().backend_name()
    );
    let mut backoff = INITIAL_RETRY_BACKOFF;
    let result: Result<(), MinerError> = loop {
        if stop.load(Ordering::Acquire) {
            break Ok(());
        }
        match miner.mine_one(&stop) {
            Ok(Some(block)) => {
                backoff = INITIAL_RETRY_BACKOFF;
                println!(
                    "block accepted height={} nonce={} tag={} block_id={} status={} fees={} payout_count={}",
                    block.height,
                    block.nonce,
                    block.pow_tag,
                    block.block_id,
                    block.status,
                    block.fees_total,
                    block.payout_count
                );
                let _ = std::io::stdout().flush();
            }
            Ok(None) => {
                if stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                // Tip pivot or exhausted nonce space: immediately refetch.
            }
            Err(error) if error.is_transient() => {
                eprintln!("solo transient error: {error} (retry in {backoff:?})");
                if sleep_interruptible(backoff, &stop) {
                    break Ok(());
                }
                backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
            }
            Err(error) => break Err(error),
        }
    };
    finish_status(&stop, status, &metrics);
    result
}

fn run_stratum(args: &[String]) -> Result<(), MinerError> {
    let mut flags = Flags::new(args);
    let mut endpoint: Option<String> = None;
    let mut worker = "gram-miner".to_string();
    let mut threads = 0usize;
    let mut nonce_batch = gram_miner::DEFAULT_NONCE_BATCH;
    let mut nonce_start = 0u64;
    let mut status_every: Option<Duration> = Some(Duration::from_millis(5000));
    let mut io_timeout = Duration::from_millis(15_000);
    let mut request_timeout = Duration::from_millis(15_000);
    let mut job_poll = Duration::from_millis(2000);
    let mut token_file: Option<PathBuf> = None;
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--pool" | "--stratum" => endpoint = Some(value),
            "--worker" => worker = value,
            "--threads" => {
                threads = usize::try_from(parse_u64(&value, "--threads")?)
                    .map_err(|_| MinerError::config("--threads is too large"))?
            }
            "--nonce-batch" => nonce_batch = parse_u64(&value, "--nonce-batch")?,
            "--nonce-start" => nonce_start = parse_u64(&value, "--nonce-start")?,
            "--status-ms" => {
                let ms = parse_u64(&value, "--status-ms")?;
                status_every = if ms == 0 {
                    None
                } else {
                    Some(Duration::from_millis(ms))
                };
            }
            "--io-timeout-ms" => io_timeout = parse_ms(&value, "--io-timeout-ms")?,
            "--request-timeout-ms" => request_timeout = parse_ms(&value, "--request-timeout-ms")?,
            "--job-poll-ms" => job_poll = parse_ms(&value, "--job-poll-ms")?,
            "--token-file" => token_file = Some(PathBuf::from(value)),
            other => {
                return Err(MinerError::config(format!(
                    "unknown stratum option '{other}' (try --help)"
                )))
            }
        }
    }
    let endpoint = endpoint
        .ok_or_else(|| MinerError::config("stratum requires --pool <host:port>"))?;
    let addr = parse_endpoint(&endpoint, "--pool")?;
    let mut config = StratumConfig::new(addr, worker);
    config.threads = threads;
    config.nonce_batch = nonce_batch;
    config.nonce_start = nonce_start;
    config.io_timeout = io_timeout;
    config.request_timeout = request_timeout;
    config.job_poll_interval = job_poll;
    if let Some(token) = load_token(token_file.as_ref(), "GRAM_MINER_STRATUM_TOKEN")? {
        let token = String::from_utf8(token)
            .map_err(|_| MinerError::config("stratum token is not valid UTF-8"))?;
        config.password = Some(Zeroizing::new(token));
    }
    let mut miner = StratumMiner::new(config)?;
    let metrics = miner.metrics();
    let stop = Arc::new(AtomicBool::new(false));
    let status = spawn_status(Arc::clone(&metrics), status_every, Arc::clone(&stop));
    println!(
        "gram-miner {} stratum pool={} worker={} threads={} backend={}",
        env!("CARGO_PKG_VERSION"),
        addr,
        miner.config().worker,
        miner.miner().threads(),
        miner.miner().backend_name()
    );
    let result = miner.run(&stop);
    finish_status(&stop, status, &metrics);
    result
}
