# Gram Windows Installer (`Gram-Setup.exe`)

Pure post-quantum Windows bootstrapper installer built with **Inno Setup 6.7+ / 7.1+** and **Minisign 2.0.1 (SLH-DSA)**.

## Security Model

1. `fetch_minisign.ps1` downloads official `minisign-2.0.1-win64.zip`, verifies its pinned SHA-256 (`C96DBA875B7B8AD9C0E5F1341182EE1854F03F8B0315DFD7FAA39A9770297BF9`), and extracts strictly `minisign-win64/x86_64/minisign.exe` (verified AMD64 PE header) into gitignored `installer/windows/vendor/minisign.exe`.
2. `gram-setup.iss` embeds `vendor/minisign.exe` with `Flags: dontcopy` (extracted only to protected `{tmp}` and cleaned up on exit) and hardcodes the release **SLH-DSA** public key (`U0...`) at compile time via `/DGramReleasePubKey=...`. Classical Ed25519 keys (`RW...`) and placeholder keys are rejected at compile time for release builds (`/DGramReleaseBuild=1`).
3. On install, `Gram-Setup.exe` downloads `SHA256SUMS` and `SHA256SUMS.minisig2`, runs:
   ```text
   minisign.exe -Vm SHA256SUMS -x SHA256SUMS.minisig2 -P <HARDCODED_SLH_DSA_PUBKEY>
   ```
   and **aborts immediately** on any non-zero exit code before downloading or installing any binary.
4. Only after SLH-DSA verification succeeds does `Gram-Setup.exe` download the selected components (`gram-gui-v1.exe`, `gram-cli-v1.exe`, `gram-miner.exe`), verify each binary via `GetSHA256OfFile` against the verified `SHA256SUMS`, copy verified binaries into `{app}`, and write `{app}\ecosystem.toml` for `gram-gui-v1`.
5. Uninstallation removes `{app}` binaries, shortcuts, `ecosystem.toml`, and the user `PATH` entry while **never deleting `%APPDATA%\Gram\`** by default.

## Building `Gram-Setup.exe`

```powershell
# 1. Stage the pinned x86_64 Minisign 2.0.1 verifier
powershell -ExecutionPolicy Bypass -File installer\windows\fetch_minisign.ps1

# 2. Compile a production release installer (real SLH-DSA public key required)
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" `
    /DGramReleaseBuild=1 `
    /DGramVersion="0.1.0" `
    /DGramReleaseTag="v0.1.0" `
    /DGramReleasePubKey="U0..." `
    installer\windows\gram-setup.iss
```

## Verification & Tamper Suite

```powershell
powershell -ExecutionPolicy Bypass -File installer\windows\test_installer_verify.ps1
```
