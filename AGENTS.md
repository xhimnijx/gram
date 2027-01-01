# Gram Workspace Agent & Developer Standing Instructions

## 1. Prebuilt Binary & Installer Staging (`.gitignored` `/prebuilt/`)

Whenever a phase or change modifies any Rust crate (`gram-gui-v1`, `gram-cli-v1`, `gram-node-v1`, `gram-miner`, or their dependencies) or `installer/windows/`, run the platform staging script before finishing so `prebuilt/<os>/` stays in sync with `HEAD`:

- **Linux / macOS (and Linux build VM):**
  ```sh
  ./scripts/stage_prebuilt.sh
  ```
  Stages `gram-gui-v1`, `gram-cli-v1`, `gram-node-v1`, `gram-miner`, and `BUILD_INFO.txt` into `prebuilt/<os>/`. Pass `--no-build` to stage already-compiled `target/release/` binaries.

- **Windows (PowerShell 5.1+):**
  ```powershell
  .\scripts\stage_prebuilt.ps1
  ```
  Builds and stages `gram-gui-v1.exe`, `gram-cli-v1.exe`, `gram-node-v1.exe`, `gram-miner.exe`, verifies the SHA-256-pinned `minisign.exe` verifier, compiles `installer/windows/gram-setup.iss` with the official SLH-DSA public key (key ID `E46D82910C95EE28`) into `prebuilt\windows\Gram-Setup.exe`, and writes `prebuilt\windows\BUILD_INFO.txt`. Supports `-NoBuild` and `-SkipInstaller`.

**Never commit anything inside `/prebuilt/`.** `/prebuilt/` is listed in root `.gitignore` for local testing and handoff only; official releases are built deterministically in CI and signed offline with `Gram-Signer.ps1` / `scripts/sign_release.sh`.

## 2. Hard Repository Invariants

- **74-file consensus freeze:** Never modify any file listed in `scripts/frozen_hashes.sha256` without explicit consensus-unfreeze coordination.
- **Zero `unsafe` & zero forbidden/GPU crates:** `./scripts/check_invariants.sh` must exit `0` across all 11 active V1 crates.
- **Zero leaked secrets/IPs/paths:** `./scripts/check_prepublic_hygiene.sh --strict-release` must exit `0`.
- **Static website integrity:** After touching `website/`, run `./website/scripts/verify_site.sh` (must exit `0`).
- **Workspace testing:** Do not run `cargo test --workspace` (legacy v0 crates remain archived); test active crates directly with `-j 4`.
