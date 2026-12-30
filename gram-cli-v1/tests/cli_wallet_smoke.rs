use std::path::PathBuf;
use std::process::{Command, Output};

use gram_cli_v1::genesis::decode_digest_hex;
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, UnsignedSpendBundleV1,
};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_gram-cli-v1")
}

fn run(args: &[String]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run gram-cli-v1")
}

fn text(output: &Output) -> String {
    format!(
        "exit={:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_ok(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(0), "{}", text(output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn value_for(stdout: &str, key: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}: ")))
        .unwrap_or_else(|| panic!("missing stdout key {key:?} in:\n{stdout}"))
        .to_string()
}

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "gram-cli-v1-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(unix)]
fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn s(value: impl Into<String>) -> String {
    value.into()
}

#[test]
fn encrypted_wallet_init_address_balance_and_secret_file_hygiene() {
    let dir = temp_dir("wallet-smoke");
    let wallet = dir.join("wallet.redb");
    let keys = dir.join("wallet.redb.keys");
    let password_file = dir.join("password.txt");
    let mnemonic_file = dir.join("mnemonic.txt");
    let chain_id = "22".repeat(64);
    std::fs::write(&password_file, "unit-test-password-do-not-print\n").unwrap();

    let init_args: Vec<String> = vec![
        s("wallet"), s("init"), s("--wallet"), wallet.display().to_string(),
        s("--password-file"), password_file.display().to_string(),
        s("--chain-id"), chain_id.clone(), s("--address-network"), s("regtest"),
    ];
    let init = run(&init_args);
    let stdout = assert_ok(&init);
    let stderr = String::from_utf8_lossy(&init.stderr).into_owned();
    assert!(stderr.contains("WARNING"), "stderr must warn about the mnemonic once: {stderr}");
    assert!(stderr.contains("exactly once"), "stderr: {stderr}");
    let mut lines = stdout.lines();
    let mnemonic = lines.next().unwrap().to_string();
    assert_eq!(mnemonic.split_whitespace().count(), 25, "init mnemonic: {mnemonic}");
    let rest = lines.collect::<Vec<_>>().join("\n");
    assert!(rest.contains("address: rgram1"), "rest: {rest}");
    assert!(rest.contains(&format!("chain_id: {chain_id}")));
    let address = value_for(&rest, "address");
    // Secret never lands in stdout/stderr beyond the single mnemonic line.
    assert!(!rest.contains(&mnemonic));
    assert!(!stderr.contains(&mnemonic));
    assert!(!stdout.contains("unit-test-password-do-not-print"));
    assert!(!stderr.contains("unit-test-password-do-not-print"));

    assert!(wallet.is_file());
    assert!(keys.is_file());
    #[cfg(unix)]
    {
        assert_eq!(mode(&wallet), 0o600, "wallet file must be 0600");
        assert_eq!(mode(&keys), 0o600, "key sidecar must be 0600");
    }
    std::fs::write(&mnemonic_file, format!("{mnemonic}\n")).unwrap();

    // Reopen without the mnemonic: encrypted sidecar + password file suffice.
    let address_out = assert_ok(&run(&[
        s("wallet"), s("address"), s("--wallet"), wallet.display().to_string(),
        s("--password-file"), password_file.display().to_string(),
    ]));
    assert_eq!(value_for(&address_out, "address"), address);

    let balance_out = assert_ok(&run(&[
        s("wallet"), s("balance"), s("--wallet"), wallet.display().to_string(),
        s("--password-file"), password_file.display().to_string(),
    ]));
    assert!(balance_out.contains("balance_total_atoms: 0"));
    assert!(balance_out.contains("notes: 0"));

    // Wrong password is a clean, non-leaking error.
    let wrong_password = dir.join("wrong-password.txt");
    std::fs::write(&wrong_password, "wrong-password\n").unwrap();
    let wrong = run(&[
        s("wallet"), s("address"), s("--wallet"), wallet.display().to_string(),
        s("--password-file"), wrong_password.display().to_string(),
    ]);
    assert_ne!(wrong.status.code(), Some(0));
    let wrong_stderr = String::from_utf8_lossy(&wrong.stderr);
    assert!(wrong_stderr.contains("wrong"), "stderr: {wrong_stderr}");
    assert!(!wrong_stderr.contains("wrong-password\n"));

    // Refuse to overwrite an existing wallet or sidecar.
    let again = run(&init_args);
    assert_ne!(again.status.code(), Some(0), "{}", text(&again));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));

    // Watch-only descriptor init from the mnemonic file.
    let watch = dir.join("watch.bin");
    let watch_out = assert_ok(&run(&[
        s("wallet"), s("watch-init"), s("--out"), watch.display().to_string(),
        s("--password-file"), password_file.display().to_string(),
        s("--mnemonic-file"), mnemonic_file.display().to_string(),
        s("--chain-id"), chain_id.clone(),
    ]));
    assert!(watch_out.contains("watch_only") || watch_out.contains("watch_file:"));
    assert!(watch.is_file());
    #[cfg(unix)]
    assert_eq!(mode(&watch), 0o600);
    assert!(!watch_out.contains(&mnemonic));
    // watch-init defaults to a mainnet address; the wallet was created with
    // --address-network regtest. A cross-network send must be refused locally
    // (before any RPC connection is attempted).
    let mainnet_address = value_for(&watch_out, "address");
    assert!(mainnet_address.starts_with("gram1"), "watch address: {mainnet_address}");
    let cross = run(&[
        s("wallet"), s("send"), s("--wallet"), wallet.display().to_string(),
        s("--password-file"), password_file.display().to_string(),
        s("--to"), mainnet_address.clone(), s("--amount"), s("1"), s("--fee"), s("1"),
    ]);
    assert_ne!(cross.status.code(), Some(0), "{}", text(&cross));
    let cross_stderr = String::from_utf8_lossy(&cross.stderr);
    assert!(cross_stderr.contains("network"), "stderr: {cross_stderr}");
    assert!(cross_stderr.contains("cross-network"), "stderr: {cross_stderr}");
    assert!(!cross_stderr.contains("RPC"), "must fail before RPC: {cross_stderr}");

    // Library-side bundle fixture for cold-inspect (no mnemonic needed).
    let chain_bytes: [u8; 64] = {
        let bytes = hex::decode(&chain_id).unwrap();
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        out
    };
    let g_pool1 = gram_pow::hash_pool_v1(&chain_bytes);
    let bundle = UnsignedSpendBundleV1 {
        g_pool1,
        anchor_root: gram_storage::commitment_empty_roots(&g_pool1)[32],
        height: 0,
        fee: 1,
        inputs: vec![BundleInputV1 {
            is_dummy: false,
            subaddr: 0,
            value: 2,
            rho: [1, 2, 3, 4],
            rcm: [5, 6, 7, 8],
            pos_bits: [false; 32],
            siblings: [[0u32; 12]; 32],
        }],
        recipient: BundleRecipientV1 {
            pk: [1u32; 12],
            ek_kem: [0u8; 1568],
            value: 1,
            rho: [9, 10, 11, 12],
            rcm: [13, 14, 15, 16],
            memo: "unit-test-memo".into(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 0,
            rho: [17, 18, 19, 20],
            rcm: [21, 22, 23, 24],
        },
        exit_openings: None,
    };
    let encoded = bundle.encode().unwrap();
    let bundle_file = dir.join("unsigned.gramusb");
    std::fs::write(&bundle_file, &encoded).unwrap();
    let inspect_out = assert_ok(&run(&[
        s("wallet"), s("cold-inspect"), s("--bundle"), bundle_file.display().to_string(),
    ]));
    assert!(inspect_out.contains("recipient_value_atoms: 1"), "{inspect_out}");
    assert!(inspect_out.contains("fee_atoms: 1"), "{inspect_out}");
    assert!(inspect_out.contains("recipient_memo: unit-test-memo"), "{inspect_out}");
    assert!(inspect_out.contains("turnstile_exit: false"), "{inspect_out}");

    let tampered = dir.join("tampered.gramusb");
    let mut bad = encoded.clone();
    bad[10] ^= 0x01;
    std::fs::write(&tampered, bad).unwrap();
    let rejected = run(&[
        s("wallet"), s("cold-inspect"), s("--bundle"), tampered.display().to_string(),
    ]);
    assert_ne!(rejected.status.code(), Some(0), "{}", text(&rejected));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("decode"));

    // decode_digest_hex helper is exported and canonical.
    let decoded = decode_digest_hex(&hex::encode(gram_pow::encode_digest_v1(&g_pool1).unwrap()))
        .unwrap();
    assert_eq!(decoded, g_pool1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn token_files_are_0600_and_values_are_never_printed() {
    let dir = temp_dir("token-smoke");
    let token_file = dir.join("rpc.token");
    let out = assert_ok(&run(&[
        s("token"), s("generate"), s("--out"), token_file.display().to_string(),
    ]));
    assert!(out.contains("not displayed"));
    let bytes = std::fs::read(&token_file).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert_eq!(text.trim_end().len(), 64);
    assert!(text.trim_end().chars().all(|character| character.is_ascii_hexdigit()));
    #[cfg(unix)]
    assert_eq!(mode(&token_file), 0o600);
    let checked = assert_ok(&run(&[
        s("token"), s("check"), s("--token-file"), token_file.display().to_string(),
    ]));
    assert!(checked.contains("valid: true"));
    assert!(checked.contains("token_bytes: 64"));
    assert!(!checked.contains(text.trim_end()), "token value leaked to stdout");
    // Refuses to overwrite without --force.
    let again = run(&[s("token"), s("generate"), s("--out"), token_file.display().to_string()]);
    assert_ne!(again.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cold_inspect_neutralizes_terminal_escapes_in_recipient_memo() {
    let dir = temp_dir("cold-inspect-escape");
    let chain_id = "33".repeat(64);
    let chain_bytes: [u8; 64] = {
        let bytes = hex::decode(&chain_id).unwrap();
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        out
    };
    let g_pool1 = gram_pow::hash_pool_v1(&chain_bytes);
    let embedded_memo = "memo\u{1b}]52;c;QQ==\u{7}\u{1b}[31m\u{9b}31m\u{202e}evil";
    let bundle = UnsignedSpendBundleV1 {
        g_pool1,
        anchor_root: gram_storage::commitment_empty_roots(&g_pool1)[32],
        height: 0,
        fee: 1,
        inputs: vec![BundleInputV1 {
            is_dummy: false,
            subaddr: 0,
            value: 2,
            rho: [1, 2, 3, 4],
            rcm: [5, 6, 7, 8],
            pos_bits: [false; 32],
            siblings: [[0u32; 12]; 32],
        }],
        recipient: BundleRecipientV1 {
            pk: [1u32; 12],
            ek_kem: [0u8; 1568],
            value: 1,
            rho: [9, 10, 11, 12],
            rcm: [13, 14, 15, 16],
            memo: embedded_memo.into(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: 0,
            rho: [17, 18, 19, 20],
            rcm: [21, 22, 23, 24],
        },
        exit_openings: None,
    };
    let path = dir.join("escape.gramusb");
    std::fs::write(&path, bundle.encode().unwrap()).unwrap();
    let stdout = assert_ok(&run(&[
        s("wallet"), s("cold-inspect"), s("--bundle"), path.display().to_string(),
    ]));
    for forbidden in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
        assert!(
            !stdout.contains(forbidden),
            "raw terminal/bidi control survived cold-inspect: {stdout:?}"
        );
    }
    assert!(
        stdout.contains("recipient_memo: memo\\x1b]52;c;QQ==\\x07\\x1b[31m\\u{009b}31m\\u{202e}evil"),
        "escaped memo missing: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
