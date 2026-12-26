# Gram independent red-team audit map

**Target:** branch `phase4-consensus`, commit `16cd7e4d467d780b38d62ca7286473ec32d58734` plus this documentation commit. **Profile:** experimental Tier-T, valueless testnet. This map directs adversarial effort; it is not a security proof or an audit result.

## 1. Repository and crate map

```text
Cargo.toml / Cargo.lock             pinned workspace; Rust 1.97.0 verification profile
core/
  gram-codec/                       canonical typed binary encoding and strict decode
  gram-types/                       constants, domains, pre-state chain ID and validator IDs
  gram-note/                        hidden addresses, commitments, nullifiers, tree, dummy notes
  gram-tx/                          fixed 2x2 transaction, 547-byte statement, txid, ProofVerifier trait
  gram-state/                       genesis, anchor window, cumulative sets, atomic blocks, burn invariant
  gram-crypto/                      ML-KEM-1024, ML-DSA-87 (feature-gated), AES-256-GCM, HKDF/HMAC/SHA-2
  gram-wallet/                      seed derivation, encryption, trial scanning, view keys, dummy construction
gram-zk-verifier/                   standalone Tier-T canonical proof decoder and STARK verifier
gram-consensus/                     fixed-four-validator PQ-BFT state machine and signed votes
gram-mempool/                       structural gate, conflicts, rate limits, bounded verification jobs
gram-net/                           bounded framing, authenticated validator envelopes, anonymous submission
gram-node/                          production verifier boundary, proposal/validation/finalization, state
gram-cli/                           offline genesis, wallet, view, scan and status operations
relation/                           RISC Zero guest relation prototype (Phase 4 synced)
methods/ + methods/guest/            RISC Zero guest entry and raw 547-byte journal commit
src/main.rs                         isolated Phase 1/prover lab binary and canonical-proof converter
spec/reference/                     independent Python stdlib oracle
spec/vector-generator/              deterministic Rust vector generator
spec/vectors/, spec/kats/           frozen bytes and official NIST ACVP KAT subset
docs/                               frozen Stage 0 specification, addenda, manifests and reports
phase2/, phase3/, phase4/           test logs, KAT evidence, dependency trees, manifests
```

`target/`, `/tmp` build logs and the local QEMU tooling are not consensus inputs. The verifier stack is independent from the prover crate: `gram-node`, `gram-consensus`, `gram-net` and `gram-mempool` do not depend on `risc0-zkvm` or `gram-prover`.

## 2. Security-critical files

### Verifier and guest

- `gram-zk-verifier/src/succinct.rs` — pinned recursion control root, seal word count, verifier parameters and digest binding.
- `gram-zk-verifier/src/canonical.rs` — exact 223,007-byte canonical proof grammar, canonicalization and `verify_canonical`.
- `gram-zk-verifier/src/claim.rs` — `ReceiptClaim::ok` binding of guest image ID and exact statement/journal digest.
- `gram-zk-verifier/src/merkle.rs` — fixed-depth allowed-control inclusion proof.
- `relation/src/lib.rs` — RISC Zero guest spend relation: `sk_spend`, `nk`, hidden address, note commitment, unconditional 32-level Merkle work, value-zero dummy predicate, value conservation.
- `methods/guest/src/main.rs` — raw `env::commit_slice(&statement)` without serde framing.
- `src/main.rs` — isolated prover harness and receipt-to-canonical converter; never reachable from node.

### Protocol core

- `core/gram-tx/src/lib.rs` — exact statement layout, proof-independent `txid`, transaction codec, `ProofVerifier` trait.
- `core/gram-state/src/lib.rs` — genesis, `W=2,000` clamp, inclusive expiry, cumulative `N`/`K`, atomic application, burn invariant.
- `core/gram-types/src/lib.rs` — 64-byte validator IDs and canonical pre-state `g`.
- `core/gram-codec/src/lib.rs` — parser canonicality and allocation bounds.
- `core/gram-note/src/lib.rs` — address/commitment/nullifier formulas, sparse tree and dummy rules.

### Crypto and wallet

- `core/gram-crypto/src/lib.rs` — pinned ML-KEM-1024 / ML-DSA-87 adapters, AES-GCM, HKDF, HMAC, SHA-512, OS RNG.
- `core/gram-wallet/src/lib.rs` — HKDF hierarchy, pre-encryption transcript `T_j`, fixed plaintext, trial decapsulation, view key, fresh dummies.
- `spec/kats/phase3_official_kats.json` — selected official NIST ACVP vectors with source hashes.
- `spec/reference/verify_vectors.py` — independent Python oracle; does not import production code.

### Consensus, mempool, network and node

- `gram-consensus/src/engine.rs`, `vote.rs`, `block.rs`, `lib.rs` — proposer/vote/quorum state machine, signatures, locks and block validation.
- `gram-mempool/src/lib.rs`, `rate.rs` — structural checks, proof-size limits, conflicts, dedup, worker queue, quotas and eviction.
- `gram-net/src/lib.rs` — length framing, validator envelope authentication, anonymous submission.
- `gram-node/src/lib.rs` — production verifier boundary, state transitions, finalized snapshots.
- `gram-node/tests/phase4_consensus.rs` — four-validator adversarial integration harness (test-only verifier).
- `gram-cli/src/main.rs` — operator/wallet commands.

## 3. Frozen invariants to attack

**Pinned Tier-T guest image ID:** `[1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382, 3352463741, 1645606516]` (little-endian word hex `53a2cc7445b9369a246ecc7de6c60b5b9c22521e7eed33677d89d2c774f61562`). Guest ELF SHA-256: `e0cb4a4bbb6a012b133f949023888d9ec26fb58f1b98beb14e8c21ce4f2e55e2`. Executor-only varied-index cycles are 4,273,422 in five segments for indices 0, 1 and 0xAAAA_5555.

1. **Statement:** exactly **547 bytes**, tag `gram/v0/statement`, NUL, then `g || version || anchor || valid_until || fee || nf1 || nf2 || C1 || Hct1 || C2 || Hct2`. Any alternate length/order/encoding must fail.
2. **Canonical proof:** exactly **223,007 bytes**, magic `GRAMZKP\0`, v1 Poseidon2 BabyBear profile. No alternate receipt codec, CBOR/fixture metadata, truncated/trailing bytes, modified seal/control proof, or caller-selected image ID/hash suite.
3. **Ciphertext:** each of exactly two outputs has a fixed **1,852-byte** ciphertext: 1,568 ML-KEM + 12 nonce + 256 padded plaintext + 16 tag.
4. **Domain separation:** empty leaf uses `gram/v0/empty-leaf`, never the zero commitment leaf; validator IDs are 64-byte SHA-512 over raw 2,592-byte ML-DSA-87 keys; all primitive domains are `gram/v0/*`.
5. **Conservation and uniqueness:** exact `u64` values with checked integer sums, fee in `[1, 2^32−1]`, a transaction has exactly two inputs and two outputs, input nullifiers and output commitments are pairwise distinct, and block overlays are cumulative. Public state must preserve `unspent = G − B`.
6. **Anchor and expiry:** only canonical roots at heights `max(0, h−2000)..=h−1`; `h <= valid_until` inclusive; proofs are against the parent tree; blocks are atomic.
7. **Consensus:** fixed `n=4`, `f=1`, quorum 3, one vote per validator/height/round/type (equivocation rejected), no aggregation or classical signatures, no timestamps in validity, no coinbase/subsidy/rewards. One Byzantine validator must not create conflicting finalized blocks or break supply; three honest validators must recover after drops/delays/partitions/restarts.
8. **Node isolation:** production node verification is only through `gram-zk-verifier` and the pinned guest ID. No `risc0-zkvm` host/prover, `risc0-groth16`, `ark-*`, `rsa`, `rzup` or `gram-prover` may enter the node binary. One accepted transitive support crate, `risc0-zkvm-platform`, exists via the verifier and must not be confused with the zkVM host/prover.

## 4. Already-disclosed Tier-T limitations (not new findings)

- **Reduced proof security:** Poseidon2-over-BabyBear gives roughly **247.255 bits of candidate digest state**, approximately **2^82.42** BHT quantum-collision ceiling. It is below 128-bit PQ soundness. Tier-T is valueless research only; Tier-M remains a hard mainnet gate.
- **No native Gram proof was executed in the VM:** a single r0vm proof attempt was OOM-killed in 7.8 GiB/no-swap QEMU TCG before producing a receipt. Consequently no valid real 223,007-byte Gram proof has been verified end-to-end in this workspace. The Phase 4 node adversarial tests use a `#[cfg(test)]` marker verifier. This is a verification gap, not an accepted proof claim.
- **State root is testnet-only:** `gram-state::state_root` sorts whole commitment/nullifier sets and is `O(N log N)` per evaluation. It must be replaced by an incremental accumulator before production.
- **Open formal proofs:** backend zero-knowledge/knowledge extraction and QROM Fiat-Shamir security are unproved; FIPS 203 ML-KEM recipient anonymity (ANO-CCA/key privacy) is not established by IND-CCA; proof-only authorization places both theft and inflation behind Tier-T soundness.

Further accepted limitations: the shipped network is deterministic framing/harness code rather than a live async daemon; consensus lacks a WAL and full Tendermint round synchronization; P2P keys are not in the chain-ID preimage; snapshots persist only finalized state; equivocation is evidence-only with no slashing; no sustained load/soak benchmark was run.

## 5. Red-team starting points

Priority attacks: statement-length/domain confusion in verifier callers; alternate proof lengths/magic and claim/image/statement substitution; the journal-encoding boundary (`env::commit_slice` versus serde); dummy input value-zero bypass and mixed-witness/coherent-value attacks; sparse-tree frontier/path ambiguity and domain collisions; cumulative uniqueness across transactions in one block; anchor-window height arithmetic and reorg/restart; canonical parser differentials; ciphertext AEAD transcript ambiguity, nonce reuse, HST/AAD substitution and trial-scan timing; view-key spend capability; validator key/domain separation and equivocation across rounds/heights; forged commit certificates; mempool conflict reservations and proof-verifier worker ordering; node dependency reachability of any prover/classical package.
