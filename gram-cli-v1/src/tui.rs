#![forbid(unsafe_code)]
//! Ratatui + crossterm operator dashboard.
//!
//! Panels: chain/sync, network/mempool, miner H/s + shares + blocks, and an
//! activity log. `render_dashboard_to_string` is a pure deterministic render
//! used by `--once`, `--snapshot WxH` and the snapshot tests.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::{Frame, Terminal};
use serde_json::Value;

use crate::args::Args;
use crate::error::CliError;
use crate::rpcclient;
use crate::secret::read_file_limited;

/// Upper bound for the optional miner statistics JSON file. Anything larger
/// is rejected without being read into memory.
pub const MAX_MINER_STATS_BYTES: usize = 65_536;

/// Neutralise terminal control sequences and bidirectional text overrides in
/// untrusted strings before they are displayed. ASCII controls (including
/// ESC/BEL/CSI/OSC introducers, newlines and DEL), C1 controls U+0080..U+009F
/// and the Unicode bidi controls U+202A..U+202E / U+2066..U+2069 are rendered
/// as printable `\xNN` / `\u{NNNN}` escapes. The result contains no character
/// that can start or steer a terminal escape sequence.
pub fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        let code = character as u32;
        if code < 0x20 || code == 0x7f {
            out.push_str(&format!("\\x{code:02x}"));
        } else if (0x80..=0x9f).contains(&code)
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
        {
            out.push_str(&format!("\\u{{{code:04x}}}"));
        } else {
            out.push(character);
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChainSnapshot {
    pub chain: String,
    pub height: u64,
    pub headers: u64,
    pub best_block_hash: String,
    pub timestamp: u64,
    pub target: String,
    pub state_root: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetworkSnapshot {
    pub peers: u64,
    pub inbound: u64,
    pub outbound: u64,
    pub mempool_txs: u64,
    pub mempool_bytes: u64,
    pub mempool_pending: u64,
    pub orphans: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MinerSnapshot {
    pub configured: bool,
    pub hashrate_hps: f64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub blocks_found: u64,
    pub threads: u64,
    pub source: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DashboardSnapshot {
    pub chain: ChainSnapshot,
    pub network: NetworkSnapshot,
    pub miner: MinerSnapshot,
    pub activity: Vec<String>,
    pub rpc_error: Option<String>,
    pub updated_at: u64,
}

impl DashboardSnapshot {
    pub fn sync_percent(&self) -> u64 {
        if self.chain.headers == 0 {
            return 0;
        }
        self.chain
            .height
            .saturating_mul(100)
            .saturating_div(self.chain.headers)
            .min(100)
    }

    pub fn push_activity(&mut self, entry: impl Into<String>) {
        let text = sanitize_terminal_text(&entry.into());
        if self.activity.last().map(String::as_str) != Some(text.as_str()) {
            self.activity.push(text);
        }
        if self.activity.len() > 256 {
            let excess = self.activity.len() - 256;
            self.activity.drain(0..excess);
        }
    }

    fn error(&mut self, message: impl Into<String>) {
        let text = sanitize_terminal_text(&message.into());
        self.rpc_error = Some(text.clone());
        self.push_activity(format!("error: {text}"));
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn parse_miner_stats(text: &str) -> Option<MinerSnapshot> {
    let value: Value = serde_json::from_str(text).ok()?;
    let number_u64 = |field: &str| value.get(field).and_then(Value::as_u64).unwrap_or(0);
    let hashrate = value
        .get("hashrate_hps")
        .and_then(Value::as_f64)
        .or_else(|| value.get("hashes_per_second").and_then(Value::as_f64))
        .unwrap_or(0.0);
    if !hashrate.is_finite() || hashrate < 0.0 {
        return None;
    }
    Some(MinerSnapshot {
        configured: true,
        hashrate_hps: hashrate,
        shares_accepted: number_u64("shares_accepted"),
        shares_rejected: number_u64("shares_rejected"),
        blocks_found: number_u64("blocks_found"),
        threads: number_u64("threads"),
        source: "file".into(),
    })
}

/// Read and parse the optional miner statistics JSON file with a hard 64 KiB
/// cap. Oversized or malformed files return a clean error and are never
/// partially fed to the dashboard.
pub fn load_miner_stats(path: &Path) -> Result<MinerSnapshot, CliError> {
    let bytes = read_file_limited(path, MAX_MINER_STATS_BYTES)
        .map_err(|error| CliError::runtime(format!("miner stats: {}", error.message)))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::runtime("miner stats file is not valid UTF-8"))?;
    parse_miner_stats(&text).ok_or_else(|| {
        CliError::runtime(
            "miner stats file is not valid JSON with a non-negative numeric hashrate_hps",
        )
    })
}

/// Refresh `snapshot` from local RPC (and an optional miner statistics file).
/// Errors are recorded inside the snapshot so the dashboard stays live.
pub fn refresh_snapshot(
    snapshot: &mut DashboardSnapshot,
    client: &mut gram_rpc::client::RpcClient,
    miner_stats_path: Option<&PathBuf>,
) {
    match rpcclient::blockchain_info(client) {
        Ok(info) => {
            snapshot.chain.chain = info
                .get("chain")
                .and_then(Value::as_str)
                .map(sanitize_terminal_text)
                .unwrap_or_default();
            snapshot.chain.height = info.get("blocks").and_then(Value::as_u64).unwrap_or(0);
            snapshot.chain.headers = info.get("headers").and_then(Value::as_u64).unwrap_or(0);
            snapshot.chain.best_block_hash = info
                .get("best_block_hash")
                .and_then(Value::as_str)
                .map(sanitize_terminal_text)
                .unwrap_or_default();
            snapshot.chain.timestamp = info
                .get("tip")
                .and_then(|tip| tip.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            snapshot.chain.target = info
                .get("target")
                .and_then(Value::as_str)
                .map(sanitize_terminal_text)
                .unwrap_or_default();
            snapshot.chain.state_root = info
                .get("state_root")
                .and_then(Value::as_str)
                .map(sanitize_terminal_text)
                .unwrap_or_default();
            snapshot.rpc_error = None;
        }
        Err(error) => snapshot.error(error.message),
    }
    match rpcclient::mempool_info(client) {
        Ok(info) => {
            let number = |field: &str| info.get(field).and_then(Value::as_u64).unwrap_or(0);
            snapshot.network.mempool_txs = number("size");
            snapshot.network.mempool_bytes = number("bytes");
            snapshot.network.mempool_pending = number("pending");
            snapshot.network.orphans = number("orphans");
        }
        Err(error) => snapshot.error(error.message),
    }
    match rpcclient::peer_info(client) {
        Ok(peers) => {
            let array = peers.as_array().cloned().unwrap_or_default();
            snapshot.network.peers = array.len() as u64;
            snapshot.network.inbound = array
                .iter()
                .filter(|peer| peer.get("direction").and_then(Value::as_str) == Some("inbound"))
                .count() as u64;
            snapshot.network.outbound = array
                .iter()
                .filter(|peer| peer.get("direction").and_then(Value::as_str) == Some("outbound"))
                .count() as u64;
        }
        Err(error) => snapshot.error(error.message),
    }
    if let Some(path) = miner_stats_path {
        match load_miner_stats(path) {
            Ok(miner) => snapshot.miner = miner,
            Err(error) => {
                let message = format!(
                    "miner stats rejected: {}",
                    sanitize_terminal_text(&error.message)
                );
                snapshot.miner = MinerSnapshot {
                    configured: false,
                    source: message.clone(),
                    ..MinerSnapshot::default()
                };
                snapshot.push_activity(format!("error: {message}"));
            }
        }
    }
    snapshot.updated_at = now_unix();
}

/// Fetch one fresh snapshot without preserving an activity history.
pub fn fetch_snapshot(
    client: &mut gram_rpc::client::RpcClient,
    miner_stats_path: Option<&PathBuf>,
) -> DashboardSnapshot {
    let mut snapshot = DashboardSnapshot::default();
    refresh_snapshot(&mut snapshot, client, miner_stats_path);
    if snapshot.rpc_error.is_none() {
        snapshot.push_activity("RPC snapshot ok");
    }
    snapshot
}

fn short_hash(text: &str, chars: usize) -> String {
    if text.chars().count() <= chars {
        text.to_string()
    } else {
        text.chars().take(chars).collect()
    }
}

pub fn format_hashrate(hps: f64) -> String {
    if !hps.is_finite() || hps < 0.0 {
        return "n/a".into();
    }
    if hps >= 1_000_000_000.0 {
        format!("{:.2} GH/s", hps / 1_000_000_000.0)
    } else if hps >= 1_000_000.0 {
        format!("{:.2} MH/s", hps / 1_000_000.0)
    } else if hps >= 1_000.0 {
        format!("{:.2} kH/s", hps / 1_000.0)
    } else {
        format!("{hps:.2} H/s")
    }
}

fn panel(title: &str, color: Color, lines: Vec<Line<'static>>) -> Paragraph<'static> {
    Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(color))
            .title(Span::styled(
                format!(" {title} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )),
    )
    .style(Style::default())
}

fn chain_lines(snapshot: &DashboardSnapshot, compact: bool) -> (Vec<Line<'static>>, String) {
    let chain = &snapshot.chain;
    let sync = snapshot.sync_percent();
    // Sanitize again at render time: callers can construct a DashboardSnapshot
    // directly, bypassing refresh_snapshot/push_activity.
    let chain_name = sanitize_terminal_text(&chain.chain);
    let best_hash = sanitize_terminal_text(&chain.best_block_hash);
    let target = sanitize_terminal_text(&chain.target);
    let state_root = sanitize_terminal_text(&chain.state_root);
    let compact_line = format!(
        "height {} | sync {}% | tip {}",
        chain.height,
        sync,
        short_hash(&best_hash, 8)
    );
    let lines = vec![
        Line::from(vec![
            Span::styled("chain ", Style::default().fg(Color::DarkGray)),
            Span::raw(if chain_name.is_empty() {
                "-".to_string()
            } else {
                chain_name.clone()
            }),
            Span::raw("  height "),
            Span::styled(chain.height.to_string(), Style::default().fg(Color::Cyan)),
            Span::raw("  headers "),
            Span::raw(chain.headers.to_string()),
            Span::raw("  sync "),
            Span::styled(format!("{sync}%"), Style::default().fg(Color::Green)),
        ]),
        Line::from(format!(
            "tip {}  time {}",
            if best_hash.is_empty() {
                "-"
            } else {
                best_hash.as_str()
            },
            chain.timestamp
        )),
        Line::from(format!(
            "target {}  state {}",
            short_hash(&target, if compact { 8 } else { 20 }),
            short_hash(&state_root, if compact { 8 } else { 20 })
        )),
    ];
    (lines, compact_line)
}

fn network_lines(snapshot: &DashboardSnapshot) -> (Vec<Line<'static>>, String) {
    let network = &snapshot.network;
    let compact_line = format!(
        "peers {} ({} in / {} out) | mempool {} tx | {} B",
        network.peers,
        network.inbound,
        network.outbound,
        network.mempool_txs,
        network.mempool_bytes
    );
    let lines = vec![
        Line::from(vec![
            Span::raw("peers "),
            Span::styled(
                network.peers.to_string(),
                Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("  inbound {}  outbound {}", network.inbound, network.outbound)),
        ]),
        Line::from(format!(
            "mempool {} tx  {} bytes  pending {}  orphans {}",
            network.mempool_txs, network.mempool_bytes, network.mempool_pending, network.orphans
        )),
    ];
    (lines, compact_line)
}

fn miner_lines(snapshot: &DashboardSnapshot) -> (Vec<Line<'static>>, String) {
    let miner = &snapshot.miner;
    let source = sanitize_terminal_text(&miner.source);
    let compact_line = if miner.configured {
        format!(
            "{} | shares {} ok / {} rej | blocks {}",
            format_hashrate(miner.hashrate_hps),
            miner.shares_accepted,
            miner.shares_rejected,
            miner.blocks_found
        )
    } else {
        "miner stats not configured (0 H/s | shares 0/0 | blocks 0)".into()
    };
    let lines = if miner.configured {
        vec![
            Line::from(vec![
                Span::styled("hashrate ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format_hashrate(miner.hashrate_hps),
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  threads {}  source {}",
                    miner.threads,
                    if source.is_empty() { "-" } else { source.as_str() }
                )),
            ]),
            Line::from(format!(
                "shares accepted {}  rejected {}  blocks found {}",
                miner.shares_accepted, miner.shares_rejected, miner.blocks_found
            )),
        ]
    } else {
        vec![
            Line::from("hashrate 0 H/s  shares 0/0  blocks 0"),
            Line::from(if source.is_empty() {
                "no miner stats source configured (use --miner-stats-file)".to_string()
            } else {
                source.clone()
            }),
        ]
    };
    (lines, compact_line)
}

fn activity_lines(snapshot: &DashboardSnapshot) -> (Vec<Line<'static>>, String) {
    // Defensive sanitization at render time (activity can be set directly).
    let mut entries: Vec<String> = snapshot
        .activity
        .iter()
        .rev()
        .map(|entry| sanitize_terminal_text(entry))
        .collect();
    if let Some(error) = &snapshot.rpc_error {
        entries.insert(0, format!("RPC error: {}", sanitize_terminal_text(error)));
    }
    let compact_line = entries
        .first()
        .cloned()
        .unwrap_or_else(|| "idle (no activity yet)".into());
    let lines = if entries.is_empty() {
        vec![Line::from("idle (no activity yet)")]
    } else {
        entries
            .into_iter()
            .map(|entry| {
                let style = if entry.starts_with("error:") || entry.starts_with("RPC error:") {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default()
                };
                Line::from(Span::styled(entry, style))
            })
            .collect()
    };
    (lines, compact_line)
}

/// Render the dashboard into a frame. Layout adapts to the terminal size.
pub fn render_dashboard(frame: &mut Frame, snapshot: &DashboardSnapshot) {
    let area = frame.area();
    let compact = area.height < 20 || area.width < 60;
    let constraints: Vec<Constraint> = if compact {
        vec![Constraint::Ratio(1, 4); 4]
    } else {
        vec![
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Min(4),
        ]
    };
    let chunks = Layout::vertical(constraints).split(area);
    render_panel(frame, chunks[0], snapshot, 0, compact);
    render_panel(frame, chunks[1], snapshot, 1, compact);
    render_panel(frame, chunks[2], snapshot, 2, compact);
    render_panel(frame, chunks[3], snapshot, 3, compact);
}

fn render_panel(
    frame: &mut Frame,
    area: Rect,
    snapshot: &DashboardSnapshot,
    index: usize,
    compact: bool,
) {
    let (title, color) = match index {
        0 => ("Chain / sync", Color::Cyan),
        1 => ("Network / mempool", Color::Magenta),
        2 => ("Miner  H/s | shares | blocks", Color::Yellow),
        _ => ("Activity", Color::Green),
    };
    let (mut lines, compact_line) = match index {
        0 => chain_lines(snapshot, compact),
        1 => network_lines(snapshot),
        2 => miner_lines(snapshot),
        _ => activity_lines(snapshot),
    };
    if compact {
        lines = vec![Line::from(compact_line)];
    }
    let widget = panel(title, color, lines);
    frame.render_widget(widget, area);
}

/// Deterministic string render used by snapshots and `--once`.
pub fn render_dashboard_to_string(snapshot: &DashboardSnapshot, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width.max(1), height.max(1));
    let mut terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(_) => return String::new(),
    };
    let _ = terminal.draw(|frame| render_dashboard(frame, snapshot));
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        let mut row = String::new();
        for x in 0..width {
            row.push_str(buffer[(x, y)].symbol());
        }
        out.push_str(row.trim_end());
        out.push('\n');
    }
    out
}

/// Stable fixture for snapshot tests and design review.
pub fn demo_snapshot() -> DashboardSnapshot {
    DashboardSnapshot {
        chain: ChainSnapshot {
            chain: "gram-mainnet-v0".into(),
            height: 4200,
            headers: 4200,
            best_block_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            timestamp: 1_798_761_600,
            target: "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            state_root: "abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abcd".into(),
        },
        network: NetworkSnapshot {
            peers: 7,
            inbound: 2,
            outbound: 5,
            mempool_txs: 3,
            mempool_bytes: 4096,
            mempool_pending: 1,
            orphans: 0,
        },
        miner: MinerSnapshot {
            configured: true,
            hashrate_hps: 1234.5,
            shares_accepted: 12,
            shares_rejected: 1,
            blocks_found: 2,
            threads: 4,
            source: "fixture".into(),
        },
        activity: vec![
            "12:00:00 block connected height 4198".into(),
            "12:00:02 share accepted".into(),
            "12:00:04 block connected height 4199".into(),
            "12:00:06 block found height 4200".into(),
        ],
        rpc_error: None,
        updated_at: 1_798_761_600,
    }
}

fn terminal_restore() {
    let _ = crossterm::terminal::disable_raw_mode();
    let mut stdout = std::io::stdout();
    let _ = crossterm::execute!(
        stdout,
        crossterm::terminal::LeaveAlternateScreen,
        crossterm::cursor::Show
    );
    let _ = stdout.flush();
}

struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self, CliError> {
        crossterm::terminal::enable_raw_mode()
            .map_err(|error| CliError::runtime(format!("cannot enable raw mode: {error}")))?;
        let mut stdout = std::io::stdout();
        if let Err(error) = crossterm::execute!(
            stdout,
            crossterm::terminal::EnterAlternateScreen,
            crossterm::cursor::Hide
        ) {
            let _ = crossterm::terminal::disable_raw_mode();
            return Err(CliError::runtime(format!(
                "cannot enter alternate screen: {error}"
            )));
        }
        let _ = stdout.flush();
        Ok(Self { active: true })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            terminal_restore();
            self.active = false;
        }
    }
}

fn parse_size(text: &str, what: &str) -> Result<(u16, u16), CliError> {
    let (width, height) = text
        .split_once(['x', 'X'])
        .ok_or_else(|| CliError::usage(format!("{what} must be WIDTHxHEIGHT, e.g. 80x24")))?;
    let width: u16 = width
        .parse()
        .map_err(|_| CliError::usage(format!("{what} width is not a valid integer")))?;
    let height: u16 = height
        .parse()
        .map_err(|_| CliError::usage(format!("{what} height is not a valid integer")))?;
    if !(20..=500).contains(&width) || !(8..=200).contains(&height) {
        return Err(CliError::usage(format!(
            "{what} must be within 20..=500 x 8..=200"
        )));
    }
    Ok((width, height))
}

pub fn run(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "miner-stats-file",
        "width",
        "height",
        "snapshot",
        "poll-ms",
    ])?;
    args.ensure_no_positionals()?;
    let width_opt = args.opt_u64("width")?;
    let height_opt = args.opt_u64("height")?;
    let snapshot_dims = match args.opt("snapshot") {
        Some(text) => Some(parse_size(text, "--snapshot")?),
        None => None,
    };
    let (mut width, mut height) = snapshot_dims.unwrap_or((80, 24));
    if let Some(value) = width_opt {
        width = u16::try_from(value).map_err(|_| CliError::usage("--width out of range"))?;
    }
    if let Some(value) = height_opt {
        height = u16::try_from(value).map_err(|_| CliError::usage("--height out of range"))?;
    }
    if width < 20 || height < 8 || width > 500 || height > 200 {
        return Err(CliError::usage(
            "dashboard size must be within 20..=500 x 8..=200",
        ));
    }
    let miner_stats = args.opt("miner-stats-file").map(PathBuf::from);
    let (mut client, addr) = rpcclient::connect_from_args(args)?;

    if args.flag("once") || snapshot_dims.is_some() {
        let snapshot = fetch_snapshot(&mut client, miner_stats.as_ref());
        print!("{}", render_dashboard_to_string(&snapshot, width, height));
        return Ok(if snapshot.rpc_error.is_some() { 1 } else { 0 });
    }

    if !std::io::stdout().is_terminal() {
        return Err(CliError::usage(
            "live TUI requires a terminal; use --once or --snapshot WxH",
        ));
    }
    let poll_ms = args
        .opt("poll-ms")
        .map(|text| {
            text.parse::<u64>()
                .map_err(|_| CliError::usage("--poll-ms must be an integer in 50..=5000"))
        })
        .transpose()?
        .unwrap_or(250);
    if !(50..=5000).contains(&poll_ms) {
        return Err(CliError::usage("--poll-ms must be in 50..=5000"));
    }

    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        terminal_restore();
        previous_hook(info);
    }));
    let guard = match TerminalGuard::enter() {
        Ok(guard) => guard,
        Err(error) => {
            let _ = std::panic::take_hook();
            return Err(error);
        }
    };
    let backend = ratatui::backend::CrosstermBackend::new(std::io::stdout());
    let mut terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(error) => {
            drop(guard);
            let _ = std::panic::take_hook();
            return Err(CliError::runtime(format!("cannot create terminal: {error}")));
        }
    };
    let mut snapshot = DashboardSnapshot::default();
    snapshot.push_activity(format!("connected to RPC {addr}"));
    let mut last_refresh: Option<Instant> = None;
    let result: Result<(), CliError> = (|| {
        loop {
            let refresh = last_refresh
                .map(|instant| instant.elapsed() >= Duration::from_secs(1))
                .unwrap_or(true);
            if refresh {
                let before = snapshot.activity.len();
                refresh_snapshot(&mut snapshot, &mut client, miner_stats.as_ref());
                if snapshot.rpc_error.is_none() && snapshot.activity.len() == before {
                    snapshot.push_activity("RPC refresh ok");
                }
                last_refresh = Some(Instant::now());
            }
            terminal
                .draw(|frame| render_dashboard(frame, &snapshot))
                .map_err(|error| CliError::runtime(format!("terminal draw failed: {error}")))?;
            if crossterm::event::poll(Duration::from_millis(poll_ms))
                .map_err(|error| CliError::runtime(format!("terminal event poll failed: {error}")))?
            {
                use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
                match crossterm::event::read()
                    .map_err(|error| CliError::runtime(format!("terminal read failed: {error}")))?
                {
                    crossterm::event::Event::Key(KeyEvent {
                        code: KeyCode::Char('q') | KeyCode::Char('Q'),
                        ..
                    }) => break,
                    crossterm::event::Event::Key(KeyEvent {
                        code: KeyCode::Char('c') | KeyCode::Char('C'),
                        modifiers,
                        ..
                    }) if modifiers.contains(KeyModifiers::CONTROL) => break,
                    crossterm::event::Event::Key(KeyEvent {
                        code: KeyCode::Char('r') | KeyCode::Char('R'),
                        ..
                    }) => last_refresh = None,
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    drop(terminal);
    drop(guard);
    let _ = std::panic::take_hook();
    result?;
    Ok(0)
}
