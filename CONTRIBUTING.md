# Contributing to Gram

Thank you for reviewing or contributing to Gram (`pool_v1`). Because Gram is a consensus-critical, post-quantum cryptocurrency preparing for independent Audit 1, contributions must preserve strict repository invariants.

## Hard Rules

1. **Respect the 74-file consensus freeze (`scripts/frozen_hashes.sha256`):**
   - Do **not** modify any file listed in `scripts/frozen_hashes.sha256` in routine PRs.
   - If you discover a consensus, cryptographic, or DoS bug inside a frozen crate, report it privately via [`SECURITY.md`](SECURITY.md) (for security vulnerabilities) or open a focused design issue before proposing an unfreeze.
2. **Zero `unsafe` code:**
   - Every active V1 crate begins with `#![forbid(unsafe_code)]` on line 1 of `src/lib.rs` / `src/main.rs` and must contain zero `unsafe` tokens in `src/**/*.rs`.
3. **Zero forbidden dependencies & pure-CPU GUI:**
   - Do not introduce classical EC/RSA/pairing/TLS/HTTP crates into any active V1 crate (`scripts/check_invariants.sh`).
   - `gram-gui-v1` must remain pure-CPU (`iced` with `default-features = false` and `tiny-skia`, zero `wgpu`/GPU crates).
4. **Never commit secrets or private infrastructure details:**
   - Never commit `.key`, `.jks`, `.pem`, bearer tokens, passwords, mnemonics, or private/Tailscale/LAN host addresses.
5. **Preserve line endings on signed assets:**
   - Root `.gitattributes` pins LF line endings on shell scripts, announcements (`website/announcements/*.txt`, `*.minisig2`), public keys (`website/keys/*.pub`), and checksums (`website/releases/SHA256SUMS*`). Never convert signed text files to CRLF.

## Development Setup

Rust `1.97.0` is pinned in `rust-toolchain.toml`.

```sh
# Run all mechanical invariants (frozen hashes, unsafe ban, dependency & GPU gates)
./scripts/check_invariants.sh

# Run pre-public secret/IP/path hygiene scan
./scripts/check_prepublic_hygiene.sh

# Verify static website integrity and zero-tracker guarantees
./website/scripts/verify_site.sh

# Run the 5-case SLH-DSA installer tamper & rollback verification suite
./installer/windows/test_installer_verify.sh
```

### Testing Active Crates

Do **not** run `cargo test --workspace` — legacy v0 crates remain archived in the tree and are not workspace-compatible with `pool_v1`. Test active crates directly with `-j 4`:

```sh
cargo test -j 4 -p gram-cli-v1 --release
cargo test -j 4 -p gram-miner --release
cargo test -j 4 -p gram-gui-v1 --release -- --test-threads=1
```

## Pull Request Expectations

- Zero compiler warnings in touched crates under `--release --locked`.
- Include unit or integration tests for every behavioral change or bug fix.
- Keep commits focused and descriptive; verify all four gates above pass locally before opening a PR.
