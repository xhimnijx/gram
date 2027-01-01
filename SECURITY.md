# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities **privately** via GitHub **Security Advisories -> Report a vulnerability** on `https://github.com/xhimnijx/gram/security/advisories`.

Do **not** open public issues, pull requests, or discussions containing exploit details, private signing keys, bearer tokens, wallet recovery phrases, or credentials.

Include:
- Affected crate/file and commit hash
- Minimal reproduction steps or failing test case
- Impact assessment and prerequisites

Please allow maintainers reasonable time to reproduce, patch, and coordinate disclosure before publishing details.

---

## Post-Quantum Release Trust Anchor (4-Channel Verification)

Gram release manifests (`SHA256SUMS`) and official announcements are signed **offline** using **Minisign 2 (SLH-DSA / FIPS 205)** — classical Ed25519 (`RW...`) keys are rejected by all signing and installer scripts. CI workflows never hold private signing keys.

Before trusting any release binary or genesis announcement, independently verify that the SLH-DSA public key (`U0...`) matches across all four channels:

1. **HTTPS well-known endpoint:** `https://gram.maximgil.com/.well-known/gram-release-key.txt` (and `/keys/gram-release-minisign2.pub`)
2. **DNS TXT record:** `_gram-release-key.gram.maximgil.com`
3. **Hardcoded Windows bootstrapper:** compiled into `Gram-Setup.exe` alongside SHA-256-pinned `minisign.exe` and trusted-comment anti-rollback version verification (`gram v<X.Y.Z> official release`)
4. **Archived Day-1 announcement:** published ahead of mainnet launch (`2027-01-06-identity.txt` + `.minisig2` at `https://gram.maximgil.com/announcements/` and archived `[ANN]` thread)

If a compromised host replaces both binaries and `SHA256SUMS`, or attempts to serve an older validly signed release (`v0.9.0` when `v1.0.0` is expected), `Gram-Setup.exe` aborts before installing any file.

---

## Consensus Freeze & Compile-Time Invariants

The protocol enforces mechanical guardrails verified on every commit by `./scripts/check_invariants.sh`:

- **74-file SHA-256 consensus freeze:** [`scripts/frozen_hashes.sha256`](scripts/frozen_hashes.sha256) locks all 74 consensus, circuit, PoW, storage, mempool, wallet, P2P, RPC, and node files. Changes require explicit maintainer coordination and re-audit.
- **`#![forbid(unsafe_code)]`:** Enforced at crate root and by source token scan across all 11 active V1 crates (`gram-circuit-v1`, `gram-pow`, `gram-storage`, `gram-mempool`, `core/gram-wallet`, `gram-net`, `gram-rpc`, `gram-node-v1`, `gram-miner`, `gram-cli-v1`, `gram-gui-v1`).
- **Banned dependency gates:** Normal and build dependency trees of all 11 active crates (`default` and `--all-features`) forbid classical EC/RSA/pairing/TLS/HTTP crates (`rsa`, `k256`, `p256`, `p384`, `p521`, `ed25519*`, `curve25519*`, `x25519*`, `secp256*`, `ecdsa*`, `elliptic*`, `groth16`, `ark-*`, `halo2*`, `risc0*`, `ml-dsa*`, `pqcrypto*`, `openssl*`, `ring`, `rustls*`, `reqwest*`, `native-tls*`).
- **Pure-CPU desktop guarantee:** `gram-gui-v1` additionally forbids all GPU crates (`wgpu*`, `naga*`, `vulkan*`, `d3d12`, `metal`, `glow`).

---

## Supported Scope

| Surface | Status |
| --- | --- |
| Active V1 crates (`gram-circuit-v1`, `gram-pow`, `gram-storage`, `gram-mempool`, `core/gram-wallet`, `gram-net`, `gram-rpc`, `gram-node-v1`, `gram-miner`, `gram-cli-v1`, `gram-gui-v1`) | In scope for pre-launch security review |
| Packaging & distribution (`installer/windows/`, `scripts/sign_release.*`, `website/`, `gram-mobile-ffi/`) | In scope |
| Frozen legacy verifier boundary (`relation`, `methods`, `gram-zk-verifier`) | Frozen / reference only |
| Legacy v0 crates (`gram-node`, `gram-consensus`, `gram-cli`, `core/gram-{note,tx,state}`) | Archived v0 — not supported |

Until independent Audit 1 completes and mainnet launches (target `2027-01-16`), only the active `pool-v1` / `main` development branch is maintained.

---

## External Platform Trust Boundaries

Gram's on-chain protocol and release signature chain contain zero classical public-key cryptography. Two external distribution boundaries inherit third-party platform requirements and are documented candidly:

1. **Web / HTTPS transport (`gram.maximgil.com`, GitHub):** Browsers require X.509 certificates; the site is configured for **ECDSA P-384 or RSA-3072+** certificates with **TLS 1.3 post-quantum key exchange** (`X25519MLKEM768`) where supported, and **never** serves as the root of trust for binaries or announcements — independent offline SLH-DSA verification is mandatory.
2. **Android APK packaging (`V1-7c`, upcoming):** Android OS enforces APK signature verification via `apksigner` (**RSA-4096** keystore). Every published APK is additionally hashed in `SHA256SUMS` and signed with the offline SLH-DSA key (`SHA256SUMS.minisig2`).

---

## Known Limitations & Cryptographic Assumptions

- **Pre-launch / No independent human audit yet:** Do not custody real funds on pre-launch binaries.
- **STARK soundness parameters:** `p3-security` reports **105-bit conjectured**, **79-bit proven LDR**, and **53-bit proven UDR** bounds for the frozen `gram-circuit-v1` configuration (SHA-512 outer FRI targets ~170-bit BHT quantum collision resistance; Poseidon1 372-bit digest targets ~124-bit BHT). See `gram-circuit-v1/src/security.rs` and `docs/GRAM_POOL_V1_SPEC.md`.
- **Dependencies & runtime:** `#![forbid(unsafe_code)]` applies to Gram's own active crates; third-party Rust dependencies and the OS/CPU runtime are outside that attribute.
- **Metadata & endpoint security:** Hiding STARKs and padded `1,852 B` ciphertexts conceal amounts, notes, and graph links on chain, but network timing, peer IP observation, view-tag access patterns, and compromised endpoints remain real threats. Wallet keys are zeroized in memory (`zeroize::Zeroizing`) and stored `0o600` on Unix, but endpoint compromise defeats software-only custody.
- **Open audit items:** See [`docs/PRE_PUBLIC_AUDIT_CHECKLIST.md`](docs/PRE_PUBLIC_AUDIT_CHECKLIST.md) for current dependency and RPC-limit audit notes.
