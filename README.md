# Gram

> **Pre-testnet research prototype — no live mainnet, 0% premine, not yet externally audited by independent humans.**

Gram is an experimental proof-of-work and private-pool protocol research repository. The active consensus candidate is `pool_v1`. It is not a production network, token offering, or audited custody product. Legacy v0 code remains in the tree for archived research and is not workspace-compatible with the active crates.

## Active `pool_v1` architecture

| Component | Construction |
| --- | --- |
| Spend proof | KoalaBear Plonky3 `0.8.0` hiding STARK; canonical `StatementV1` and bounded `ProofV1` (512 KiB cap) |
| Commitments | Poseidon1-24 hash, depth-32 incremental tree over 48-byte canonical field digests |
| Nullifiers | 384-bit canonical nullifier set in a path-compressed radix SMT |
| Notes | ML-KEM-1024 + AES-256-GCM in the fixed 1,852-byte `ct_v1`; version byte, 1-byte view-tag fast filter, view-tag/plaintext/AAD helpers |
| PoW | Argon2d v1.3, 8 MiB memory, 316-byte header; 2-minute Block-1 ASERT target schedule |
| Block reward | Public-only P2Pool `CoinbaseV1`, 1–128 outputs, canonical 26 + 88·n byte encoding; unallocated reward is accounted as burned |
| Block limits | `MAX_REGULAR_TXS = 16`; encoded block cap 8 MiB; transaction-specific static and proof-size checks |
| Memory safety | `#![forbid(unsafe_code)]` on the active pure-Rust crates |

The normative layouts and state transitions are in [the `pool_v1` circuit/pool specification](docs/GRAM_POOL_V1_SPEC.md) and [the PoW Stage 0 specification](docs/GRAM_POW_STAGE0_SPEC.md), including the Rev 2 `pool_v1` amendment.

## Native benchmark snapshot

One native x86-64 consumer run on an Intel i7-1185G7 measured approximately:

- prove: **~7.9 s**
- verify: **~34 ms**
- peak memory: **~413 MB**
- proof size: **~312–331 KB**

These are one-machine native observations, not guarantees or a consensus benchmark. Verification cost and proof size vary with the circuit and witness; QEMU TCG runs are much slower.

## Cryptographic security disclosure

The `p3-security` analysis exposes the limits of the current parameter set rather than treating STARK soundness as a single number:

- **105-bit conjectured** overall bound
- **79-bit proven LDR**
- **53-bit proven UDR**

The SHA-512 outer FRI gives about **170-bit BHT quantum collision** resistance. The Poseidon1 372-bit digest gives about **124-bit BHT** security. These are not claims that the whole protocol has 105, 79, 53, 170, or 124 bits of security in every attack model. Read the full premise and parameter discussion in [GRAM_POOL_V1_SPEC.md](docs/GRAM_POOL_V1_SPEC.md) and the [security module](gram-circuit-v1/src/security.rs).

## Workspace status

| Crate/path | Status |
| --- | --- |
| `gram-circuit-v1`, `gram-pow`, `gram-storage`, `gram-mempool`, `core/gram-wallet` | **Active `pool_v1`** — the CI/test scope in this phase |
| `relation`, `methods`, `gram-zk-verifier`, `core/gram-crypto`, `core/gram-types`, `core/gram-codec` | Supporting or frozen V1 components; not all are part of the active CI test set |
| `core/gram-note`, `core/gram-tx`, `core/gram-state`, `gram-consensus`, `gram-net`, `gram-node`, `gram-cli` | Legacy v0 or unmigrated consumers; **not safe to build/test as one workspace** yet. P2P/node/RPC migration is pending V1-5 and miner/CLI pending V1-6 |

Do **not** run `cargo test --workspace` as a CI gate at this stage. The active `pool_v1` crates are tested individually.

## Local build and test

The repository pins Rust `1.97.0` in `rust-toolchain.toml`. Cargo is capped to four jobs in the checks and CI:

```sh
./scripts/check_invariants.sh

cargo check -j 4 -p gram-circuit-v1 -p gram-pow -p gram-storage \
  -p gram-mempool -p gram-wallet --release

cargo test -j 4 -p gram-pow --release
cargo test -j 4 -p gram-mempool --features test-utils --release -- --test-threads=1
cargo test -j 4 -p gram-storage --features test-utils --release -- --test-threads=1
cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1
```

The `test-utils` feature is opt-in and exposes test-only provers/verifiers or reduced KDF parameters; production/default builds do not compile those shortcuts. Real Plonky3 proof suites are slow on development VMs and are scheduled separately in CI.

## Documentation

- [`docs/GRAM_POOL_V1_SPEC.md`](docs/GRAM_POOL_V1_SPEC.md) — frozen circuit, statement, proof, commitment/nullifier and exit relation
- [`docs/GRAM_POW_STAGE0_SPEC.md`](docs/GRAM_POW_STAGE0_SPEC.md) — consensus, PoW, coinbase, ciphertext and wallet/storage boundaries, including the Rev 2 amendment
- [`docs/PHASE_V1_4_REPORT.md`](docs/PHASE_V1_4_REPORT.md) — latest wallet hardening status and disclosed limits
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting and scope

## Status and responsible use

This code is for research, review and adversarial testing. It is pre-testnet, has not been independently audited by humans, and must not be used to custody real value. Known wallet limitations and remaining frozen-crate gaps are documented in the phase reports under `docs/`.
