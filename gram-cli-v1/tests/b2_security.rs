use std::process::{Command, Output};

use gram_cli_v1::tui::{
    demo_snapshot, load_miner_stats, render_dashboard_to_string, sanitize_terminal_text,
    MAX_MINER_STATS_BYTES,
};
use gram_cli_v1::wallet::display_payment_memo;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_gram-cli-v1")
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run gram-cli-v1")
}

fn is_forbidden(character: char) -> bool {
    let code = character as u32;
    code < 0x20
        || code == 0x7f
        || (0x80..=0x9f).contains(&code)
        || (0x202a..=0x202e).contains(&code)
        || (0x2066..=0x2069).contains(&code)
}

fn assert_no_controls(text: &str, label: &str) {
    if let Some(character) = text.chars().find(|character| is_forbidden(*character)) {
        panic!(
            "{label}: raw control U+{:04X} survived in {text:?}",
            character as u32
        );
    }
}

#[test]
fn sanitize_terminal_text_escapes_ascii_c1_and_bidi_controls() {
    let input = format!(
        "a\u{1b}]52;c;QQ==\u{7}\u{1b}[31m\u{7f}\u{85}\u{9b}\u{202a}\u{202e}\u{2066}\u{2069}\n\tb"
    );
    let output = sanitize_terminal_text(&input);
    assert_no_controls(&output, "sanitized text");
    assert!(output.contains("\\x1b"), "ESC not escaped: {output}");
    assert!(output.contains("\\x07"), "BEL not escaped: {output}");
    assert!(output.contains("\\x7f"), "DEL not escaped: {output}");
    assert!(output.contains("\\u{0085}"), "C1 not escaped: {output}");
    assert!(output.contains("\\u{009b}"), "C1 CSI not escaped: {output}");
    assert!(output.contains("\\u{202a}"), "bidi not escaped: {output}");
    assert!(output.contains("\\u{202e}"), "bidi not escaped: {output}");
    assert!(output.contains("\\u{2066}"), "bidi not escaped: {output}");
    assert!(output.contains("\\u{2069}"), "bidi not escaped: {output}");
    assert!(output.contains("\\x0a"), "newline not escaped: {output}");
    assert!(output.contains("\\x09"), "tab not escaped: {output}");
    // Plain printable text (all demo snapshot strings) is unchanged.
    assert_eq!(sanitize_terminal_text("plain ASCII 123 !@#"), "plain ASCII 123 !@#");
    assert_eq!(sanitize_terminal_text("caf\u{e9}"), "caf\u{e9}");
    // Idempotent: the escaped form contains no control characters.
    assert_eq!(sanitize_terminal_text(&output), output);
}

#[test]
fn injected_osc52_bel_and_csi_do_not_survive_tui_render() {
    let esc = '\u{1b}';
    let bel = '\u{7}';
    let csi = '\u{9b}';
    let mut snapshot = demo_snapshot();
    snapshot.chain.chain = format!("evil{esc}]52;c;QQ=={bel}{esc}[2J");
    snapshot.chain.best_block_hash = format!("aa{esc}[31mbb");
    snapshot.chain.target = format!("cc{bel}dd");
    snapshot.chain.state_root = format!("ee{esc}[2Jff");
    snapshot.rpc_error = Some(format!("{esc}]52;c;QQ=={bel}{esc}[2J{bel}"));
    snapshot.miner.source = format!("file{bel}{esc}[6n{csi}2J\u{202e}txt");
    snapshot.activity.push(format!("evil{esc}[31m{bel}{csi}2J\u{2066}x"));

    for (width, height) in [(80u16, 24u16), (40, 12), (160, 48)] {
        let rendered = render_dashboard_to_string(&snapshot, width, height);
        for (index, line) in rendered.split('\n').enumerate() {
            assert_no_controls(line, &format!("render {width}x{height} line {index}"));
        }
        assert!(rendered.contains("\\x1b"), "escaped ESC missing at {width}x{height}");
        assert!(rendered.contains("\\x07"), "escaped BEL missing at {width}x{height}");
        if height >= 20 && width >= 60 {
            // Non-compact layout shows miner source and activity lines, which
            // carry the C1 CSI and bidi payloads.
            assert!(rendered.contains("\\u{009b}"), "escaped C1 CSI missing at {width}x{height}");
            assert!(rendered.contains("\\u{202e}"), "escaped bidi missing at {width}x{height}");
        }
        assert!(
            !rendered.contains("]52;c;QQ==") || rendered.contains("\\x1b]52;c;QQ=="),
            "OSC52 sequence not neutralised at {width}x{height}"
        );
    }
}

#[test]
fn tui_activity_and_error_fields_are_sanitized_when_stored() {
    let mut snapshot = demo_snapshot();
    snapshot.push_activity("bad\u{1b}]52;c;QQ==\u{7}\u{202e}");
    let stored = snapshot.activity.last().unwrap();
    assert_no_controls(stored, "stored activity");
    assert!(stored.contains("\\x1b]52;c;QQ=="));
    let rendered = render_dashboard_to_string(&snapshot, 80, 24);
    for line in rendered.split('\n') {
        assert_no_controls(line, "rendered activity");
    }
}

#[test]
fn oversized_miner_stats_file_is_rejected_by_limit() {
    let directory = std::env::temp_dir().join(format!(
        "gram-cli-v1-miner-stats-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&directory).unwrap();

    let oversized = directory.join("oversized.json");
    let content = vec![b' '; MAX_MINER_STATS_BYTES + 1];
    std::fs::write(&oversized, content).unwrap();
    let error = load_miner_stats(&oversized).expect_err("oversized stats must be rejected");
    assert!(error.message.contains("65536"), "error: {}", error.message);

    let valid = directory.join("valid.json");
    std::fs::write(
        &valid,
        r#"{"hashrate_hps":1234.5,"shares_accepted":7,"shares_rejected":2,"blocks_found":1,"threads":4}"#,
    )
    .unwrap();
    let miner = load_miner_stats(&valid).expect("valid stats must load");
    assert!(miner.configured);
    assert!((miner.hashrate_hps - 1234.5).abs() < f64::EPSILON);
    assert_eq!(miner.shares_accepted, 7);
    assert_eq!(miner.shares_rejected, 2);
    assert_eq!(miner.blocks_found, 1);
    assert_eq!(miner.threads, 4);
    assert_eq!(miner.source, "file");

    let malformed = directory.join("malformed.json");
    std::fs::write(&malformed, b"not json at all").unwrap();
    let error = load_miner_stats(&malformed).expect_err("malformed stats must be rejected");
    assert!(error.message.contains("miner stats"), "error: {}", error.message);

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn payment_memo_for_verify_output_neutralises_escapes() {
    let memo = format!(
        "pay\u{1b}]52;c;QQ==\u{7}\u{1b}[31m\u{9b}2J\u{202e}evil"
    );
    let output = display_payment_memo(memo.as_bytes());
    assert_no_controls(&output, "display_payment_memo");
    assert!(output.contains("\\x1b]52;c;QQ=="), "output: {output}");
    assert!(output.contains("\\x07"), "output: {output}");
    assert!(output.contains("\\u{009b}"), "output: {output}");
    assert!(output.contains("\\u{202e}"), "output: {output}");
    assert_eq!(display_payment_memo(b"invoice 42"), "invoice 42");
    // Non-UTF8 bytes are lossily converted but still contain no raw controls.
    let lossy = display_payment_memo(&[0xff, 0x1b, 0x07, 0x41]);
    assert_no_controls(&lossy, "lossy memo");
    assert!(lossy.contains("\\x1b") && lossy.contains("\\x07"));
}

#[test]
fn bool_stdin_flags_parse_for_node_tui_and_wallet() {
    let cases: &[(&[&str], &str)] = &[
        (&["node", "--rpc-token-stdin", "--help"], "node"),
        (&["node", "--stratum-token-stdin", "--help"], "node"),
        (&["node", "--public-wallet-rpc-token-stdin", "--help"], "node"),
        (&["node", "--public-wallet-rpc-trust-forwarded-for", "--help"], "node"),
        (&["tui", "--token-stdin", "--help"], "tui"),
        (&["wallet", "init", "--password-stdin", "--help"], "wallet"),
        (&["wallet", "init", "--passphrase-stdin", "--help"], "wallet"),
        (&["wallet", "restore", "--mnemonic-stdin", "--help"], "wallet"),
        (&["wallet", "sync", "--token-stdin", "--help"], "wallet"),
        (&["wallet", "verify-payment-proof", "--proof-stdin", "--help"], "wallet"),
    ];
    for (args, expected) in cases {
        let output = run(args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args {args:?} were not parsed as boolean stdin flags: stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains(expected),
            "args {args:?} did not reach {expected} help: {stdout}"
        );
        assert!(
            !stderr.contains("requires a value"),
            "args {args:?} consumed --help as a value: {stderr}"
        );
    }
}

#[test]
fn new_secret_value_flag_names_are_registered() {
    for name in [
        "stratum-token",
        "stratum-password",
        "rpc-password",
        "ovk",
        "dk",
        "public-wallet-rpc-token",
    ] {
        assert!(
            gram_cli_v1::args::SECRET_FLAGS.contains(&name),
            "SECRET_FLAGS is missing {name}"
        );
    }
}

#[test]
fn mainnet_node_and_miner_prelaunch_lockout() {
    let expected = gram_cli_v1::node::MAINNET_PRELAUNCH_LOCK_MESSAGE;
    let db = std::env::temp_dir().join(format!(
        "gram-cli-mainnet-lock-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db);
    let db_str = db.to_string_lossy().into_owned();
    let placeholder_chain_id = hex::encode(
        gram_pow::mainnet_chain_id(gram_pow::GENESIS_TIME).expect("placeholder mainnet chain_id"),
    );

    let locked_cases: Vec<Vec<&str>> = vec![
        vec!["node", "--db", &db_str],
        vec!["node", "--db", &db_str, "--network", "mainnet"],
        vec!["node", "--db", &db_str, "--network", "gram-mainnet-v0"],
        vec!["node", "--db", &db_str, "--chain-id", &placeholder_chain_id],
        vec![
            "miner",
            "solo",
            "--rpc",
            "127.0.0.1:8545",
            "--payout",
            "gram1qqqqqqqqqqqqqqqqqqqqqqqqqq",
        ],
        vec![
            "miner",
            "solo",
            "--rpc",
            "127.0.0.1:8545",
            "--payout=GRAM1QQQQQQQQQQQQ",
        ],
    ];

    for case in locked_cases {
        let out = run(&case);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {case:?} must exit 2 under pre-launch lockout; stderr={stderr}"
        );
        assert!(
            stderr.contains(expected),
            "case {case:?} must display exact pre-launch lock message; stderr={stderr}"
        );
    }
    assert!(
        !db.exists(),
        "locked mainnet node invocations must never create chain storage"
    );
}
