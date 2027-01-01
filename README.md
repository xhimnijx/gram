<p align="center">
  <img src="website/assets/gram-mark.svg" alt="Gram mark" width="72" height="72">
</p>

# Gram (`pool_v1`)

> **Pre-launch software — Mainnet target: January 16, 2027 · 0% premine · 0% ICO · 0% dev tax · Not yet independently audited by external humans.**

Gram is a fair-launch, privacy-preserving, post-quantum Proof-of-Work cryptocurrency written from scratch in pure Rust with `#![forbid(unsafe_code)]` enforced across all 11 active V1 crates.

- **Website & Technical Spec:** [gram.maximgil.com](https://gram.maximgil.com/) ([Specification](https://gram.maximgil.com/spec.html) · [Downloads](https://gram.maximgil.com/downloads.html) · [Signed Announcements](https://gram.maximgil.com/announcements/index.html) · [Security](https://gram.maximgil.com/security.html))
- **Audit & Verification Docs:** [`docs/AUDIT_MAP.md`](docs/AUDIT_MAP.md) · [`docs/PRE_PUBLIC_AUDIT_CHECKLIST.md`](docs/PRE_PUBLIC_AUDIT_CHECKLIST.md) · [`docs/PHASE_V1_6_REPORT.md`](docs/PHASE_V1_6_REPORT.md) · [`SECURITY.md`](SECURITY.md)

---

## Protocol Summary (Verified Constants)

Every figure below is read directly from the frozen consensus crates (`scripts/frozen_hashes.sha256`):

| Subsystem | Specification |
| --- | --- |
| **Proof-of-Work** | Argon2d v1.3 (`m = 8,192 KiB`, `t = 1`, `p = 1`, 32-byte tag), canonical 316-byte little-endian header, 64-byte `chain_id` salt/AD binding |
| **Block Spacing & Difficulty** | `120 s` target spacing; exact-integer Block-1-anchored ASERT (`Q = 2^32`, zero floating point): `14,400 s` (4 h) half-life through height `1,051,200`, then `172,800 s` (48 h) |
| **Monetary Policy** | `1 GRAM = 100,000,000 atoms`; `0 GRAM` genesis; `50 GRAM` initial reward; 6 halvings every `1,051,200` blocks (~4 yr) -> `103,477,500 GRAM` pre-tail -> `0.78125 GRAM` perpetual tail from block `6,307,201+` |
| **Coinbase Maturity** | Consensus activation at `H + 100` (`MATURITY_BLOCKS = 100` on `mainnet`, `testnet`, `regtest`); wallet spendable at `H + 105` (106 total confirmations) |
| **Shielded Spend Proofs** | KoalaBear Plonky3 `0.8.0` `HidingFriPcs` STARK; Poseidon1 372-bit internal commitment tree (depth 32) + SHA-512 outer FRI & Fiat-Shamir; `StatementV1 = 345 B`; `ProofV1` typical `~322–329 KiB` (`512 KiB` cap) |
| **STARK Soundness Disclosure** | Reported `p3-security` bounds: **105-bit conjectured**, **79-bit proven LDR**, **53-bit proven UDR** (~170-bit BHT SHA-512 FRI, ~124-bit BHT Poseidon1) — see [`gram-circuit-v1/src/security.rs`](gram-circuit-v1/src/security.rs) |
| **Note Encryption & Addresses** | ML-KEM-1024 (FIPS 203) + AES-256-GCM in fixed `1,852 B` `CT_V1` with 1-byte view tag and encrypted memos (up to `88 B` authenticated outgoing / `224 B` direct); Bech32 `AddressV1` (`gram1` / `tgram1` / `rgram1`); offline `PaymentProofV1` |
| **Storage & Pruning** | Pure-Rust `redb` (`Durability::Immediate`) with `Archive`, `Proofs` (default, `keep_blocks = 2,000`, ~98% historical disk reduction with full genesis wallet sync), and `Consensus` modes |
| **Public Wallet Gateway** | V1-7a 9-method read-only & broadcast HTTP JSON-RPC edge (`getblockchaininfo`, `getmempoolinfo`, `getblockheader`, `getblock`, `getstrippedblock`, `getstrippedblockrange`, `getcommitmentpath`, `getanchorroots`, `sendrawtransaction`) |
| **Memory & Dependency Hygiene** | `#![forbid(unsafe_code)]` on all 11 active V1 crates; zero classical EC/RSA/pairing/TLS crates in active dependency graphs; zero GPU crates in `gram-gui-v1` (pure-CPU `iced` + `tiny-skia`) |

---

## Workspace Map

### Active V1 Crates (11/11 `#![forbid(unsafe_code)]`, Gated by `scripts/check_invariants.sh`)

| Path | Role | Frozen |
| --- | --- | --- |
| `gram-circuit-v1/` | KoalaBear Plonky3 `0.8.0` hiding STARK circuit, `StatementV1`, `ProofV1`, SHA-512 challenger | Yes |
| `gram-pow/` | Canonical header/block/coinbase codecs, Argon2d v1.3 PoW, integer ASERT, emission | Yes |
| `gram-storage/` | `redb` schema v2 chain store, journaled reorgs, `Archive`/`Proofs`/`Consensus` pruning | Yes |
| `gram-mempool/` | Proof-verifying mempool, fee-rate ordering, nullifier/anchor conflict tracking | Yes |
| `core/gram-wallet/` | Encrypted `wallet.redb` + `wallet.redb.keys`, 25-word mnemonic, ML-KEM-1024 scanning, `PaymentProofV1` | Yes |
| `gram-net/` | P2P header sync, peer scoring, eclipse/rate defenses, `HeaderChain` | Yes |
| `gram-rpc/` | Loopback/bearer-authenticated operator HTTP JSON-RPC server & typed client | Yes |
| `gram-node-v1/` | Full `NodeV1` runtime composing storage, mempool, P2P, block templates, and RPC | Yes |
| `gram-miner/` | Multi-threaded Argon2d v1.3 solo CPU miner | Active |
| `gram-cli-v1/` | Full CLI wallet, node runner, TUI dashboard, and V1-7a public wallet RPC gateway | Active |
| `gram-gui-v1/` | Pure-CPU `iced` desktop wallet, embedded `Proofs` node, CPU miner, transaction inspector, V1-7a pairing gateway | Active |

### Supporting Packages & Packaging

| Path | Role |
| --- | --- |
| `gram-mobile-ffi/` | C-ABI FFI bridge sharing 100% `wallet.redb` format parity for mobile clients (Android `V1-7c` upcoming) |
| `installer/windows/` | `Gram-Setup.exe` Inno Setup bootstrapper with bundled SHA-256-pinned `minisign.exe` (SLH-DSA) and trusted-comment anti-rollback |
| `website/` | Zero-tracker, self-hosted static source for `gram.maximgil.com` and `/announcements/` |
| `core/gram-crypto`, `core/gram-codec`, `core/gram-types`, `gram-zk-verifier`, `relation`, `methods` | Supporting/frozen shared libraries and historical verifier boundary |
| `gram-node`, `gram-consensus`, `gram-cli`, `core/gram-{note,tx,state}` | Legacy v0 prototypes — excluded from active CI; **do not run `cargo test --workspace`** |

---

## Quickstart (Build From Source)

Rust `1.97.0` is pinned via [`rust-toolchain.toml`](rust-toolchain.toml). Cap Cargo jobs with `-j 4` on memory-constrained hosts.

```sh
# 1. Verify all 74 frozen consensus file hashes, zero unsafe, and zero forbidden/GPU crates
./scripts/check_invariants.sh

# 2. Build the active user-facing binaries (locked to Cargo.lock)
cargo build --release --locked -j 4 -p gram-gui-v1 -p gram-cli-v1 -p gram-miner

# 3. Launch the pure-CPU desktop wallet in an isolated regtest sandbox
./target/release/gram-gui-v1 --network regtest --data-dir /tmp/gram-regtest-demo

# Or launch on testnet
./target/release/gram-gui-v1 --network testnet --data-dir /tmp/gram-testnet-demo
```

On Linux, building `gram-gui-v1` requires standard X11/Wayland/xkbcommon headers (`libx11-dev libxkbcommon-dev libwayland-dev` on Debian/Ubuntu). On Windows and macOS, no extra graphics SDK is required because `gram-gui-v1` renders exclusively on CPU via `tiny-skia`.

### Reproducible Builds & Post-Quantum Release Verification

Official releases are built deterministically and signed **offline** with **Minisign 2 (SLH-DSA / FIPS 205)** — CI never holds signing keys:

```sh
# Verify a downloaded release manifest against the official SLH-DSA public key (starts with "U0")
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -P "<OFFICIAL_SLH_DSA_PUBKEY>"

# Check that the verified trusted comment matches the expected version:
#   Trusted comment: gram v<MAJOR>.<MINOR>.<PATCH> official release
# Then verify every binary digest:
sha256sum -c SHA256SUMS

# Reproduce Linux CLI/miner binaries locally and assert bit-for-bit equality:
./scripts/build_release.sh --verify-repro --locked
```

Cross-check the official SLH-DSA public key across all four independent channels documented in [`SECURITY.md`](SECURITY.md).

---

## Honest Limitations & Launch Status

- **Pre-launch / Not audited:** Mainnet is targeted for **January 16, 2027** with **0% premine, 0% ICO, and 0% dev tax**. Genesis will anchor to a pre-announced future Bitcoin block hash so nobody (including the maintainer) can pre-mine block 1. No independent third-party human security audit has been completed yet — do not custody real value on test binaries.
- **Proof size & proving latency:** Plonky3 hiding STARK proofs are `~322–329 KiB` and take roughly `~5–45 s` to generate locally on consumer CPUs (~7.9 s on a native Intel i7-1185G7; ~34 ms verify). `Proofs` pruning mode reduces historical disk usage by ~98% while preserving full genesis wallet sync.
- **CPU-first launch:** Solo CPU mining (`gram-miner` and embedded in `gram-gui-v1`) ships first; GPU miner (`V1-6b`) and Android client (`V1-7c`) are scheduled after core desktop/node stabilization.
- **External platform trust boundaries:** Protocol cryptography and Minisign 2 release signatures are pure post-quantum, while external distribution layers inherit platform constraints (HTTPS TLS uses P-384/RSA-3072+ certificates with TLS 1.3 PQ key exchange; Android APKs require an `apksigner` RSA-4096 keystore in addition to SLH-DSA `SHA256SUMS.minisig2`).

---

## License

Active V1 user-facing crates (`gram-gui-v1`, `gram-cli-v1`, `gram-miner`, `gram-mobile-ffi`) and repository tooling are licensed under the [MIT License](LICENSE). `gram-circuit-v1` is dual-licensed under `MIT OR Apache-2.0`; `gram-zk-verifier` is licensed under `Apache-2.0`. See each crate's `Cargo.toml` for exact metadata.
