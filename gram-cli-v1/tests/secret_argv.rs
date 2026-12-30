use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_gram-cli-v1")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run gram-cli-v1")
}

#[test]
fn secret_value_flags_are_rejected_for_every_command() {
    let secret = "TOP_SECRET_VALUE_do_not_echo_42";
    let cases: &[(&[&str], &str)] = &[
        (&["wallet", "init", "--wallet", "x.redb", "--password"], secret),
        (&["wallet", "send", "--wallet", "x.redb", "--token"], secret),
        (&["wallet", "restore", "--mnemonic"], secret),
        (&["wallet", "cold-sign", "--passphrase"], secret),
        (&["wallet", "cold-sign", "--seed"], secret),
        (&["genesis", "generate", "--sk"], secret),
        (&["token", "check", "--token"], secret),
        (&["tui", "--bearer-token"], secret),
        (&["wallet", "init", "--stratum-token"], secret),
        (&["wallet", "init", "--stratum-password"], secret),
        (&["wallet", "init", "--rpc-password"], secret),
        (&["node", "--public-wallet-rpc-token"], secret),
        (&["wallet", "watch-init", "--ovk"], secret),
        (&["wallet", "watch-init", "--dk"], secret),
    ];
    for (prefix, value) in cases {
        let mut args = prefix.to_vec();
        args.push(value);
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "args: {args:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.is_empty(), "stdout must stay empty");
        assert!(stderr.contains("secret flag"), "stderr: {stderr}");
        assert!(stderr.contains("argv"), "stderr: {stderr}");
        assert!(!stderr.contains(secret), "secret value leaked in stderr");
        assert!(!stdout.contains(secret));
    }
}

#[test]
fn secret_equals_form_is_rejected_without_echo() {
    let secret = "inline_SECRET_do_not_print_99";
    let output = run(&["wallet", "init", &format!("--password={secret}"), "--wallet", "x"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("secret flag"), "stderr: {stderr}");
    assert!(!stderr.contains(secret));
    let output = run(&["token", "check", &format!("--token={secret}")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    // underscore variants and case variants of a secret flag are still caught
    let output = run(&["wallet", "init", "--wallet_password", secret]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("secret flag"));
}

#[test]
fn documented_help_and_version_work() {
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("gram-cli-v1"));
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    for command in ["node", "wallet", "miner", "genesis", "tui", "token"] {
        assert!(text.contains(command), "help is missing {command}");
    }
    assert!(text.contains("never accepted on argv"));
}

#[test]
fn source_options_are_not_mistaken_for_secret_flags() {
    // --token-file is a *path*, not a secret value. It must reach the command
    // (and fail there because the file does not exist), not be rejected as a
    // secret argv flag.
    let output = run(&[
        "token",
        "check",
        "--token-file",
        "Z:/definitely/not/a/real/token/file",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("secret flag"), "stderr: {stderr}");
    assert_ne!(output.status.code(), Some(0));
}
