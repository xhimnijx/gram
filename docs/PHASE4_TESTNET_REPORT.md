# Gram Phase 4 — Track B merge and four-validator testnet shell

**Branch:** `phase4-consensus`. **Status:** Phase 4 implementation and in-memory adversarial verification complete for review; Phase 5 not started. No `r0vm` proving was run inside the VM, no `cargo clean`, and Cargo was capped at `-j 4`. This is not a live-daemon or real-proof acceptance claim.

## Step 1 — verifier merge and guest sync

Track B's `gram-zk-verifier` and `docs/TIER_T_POSEIDON2_MANIFEST.md` / `docs/GRAM_STAGE_0_REV3_1_ADDENDUM.md` were imported. The verifier suite passes on Linux: **15 tests passed** (5 library, 10 integration), including both genuine public RISC Zero v3.2.0 succinct fixtures and deterministic wrong-image, statement, header, tail and seal mutations. It has no `risc0-zkvm`, Groth16, Ark, RSA or rzup dependency. Evidence: [verifier-tests.log](../phase4/verifier-tests.log).

`gram-node::NodeVerifier` is the production `ProofVerifier`; it calls `verify_canonical` with the pinned guest ID below, requires a 547-byte statement and exactly 223,007 canonical proof bytes. Mempool independently enforces those lengths. No mock is reachable in non-test node code; the test harness uses a `#[cfg(test)]` marker verifier.

The guest relation now uses the finalized `gram/v0/*` domains, `gram/v0/empty-leaf`, the 547-byte `gram/v0/statement`, and the pre-state chain ID derived from raw ML-DSA-87 validator keys. It calls `env::commit_slice(&statement)`, so the journal is the raw 547 bytes with no serde length prefix. The host harness reads `receipt.journal.bytes` directly.

**Final guest ID words:** `[1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382, 3352463741, 1645606516]`  
**Guest ID hex (little-endian words):** `53a2cc7445b9369a246ecc7de6c60b5b9c22521e7eed33677d89d2c774f61562`  
**Guest ELF SHA-256:** `e0cb4a4bbb6a012b133f949023888d9ec26fb58f1b98beb14e8c21ce4f2e55e2`

Executor-mode IPC via prebuilt `r0vm` reports:

```text
scenario=real_indices_0_1 guard_cycles=4273422 segments=5 journal_matches=true
scenario=mixed_indices_0_1 guard_cycles=4273422 segments=5 journal_matches=true
scenario=mixed_indices_0_0 guard_cycles=4273422 segments=5 journal_matches=true
scenario=mixed_indices_0_AAAA5555 guard_cycles=4273422 segments=5 journal_matches=true
cycle_counts_equal=true
```

The old guest ID is invalidated. The isolated prover binary now includes a receipt-to-canonical converter which verifies the RISC0 receipt, computes the Track B claim digest, builds the fixed 223,007-byte canonical proof, verifies it through `gram-zk-verifier`, and writes it for the native benchmark. This converter was compiled but not executed because it requires a real proof. `scripts/benchmark-native.sh` now runs a native proof, conversion and standalone canonical verification. Updated manifest: [phase4/manifest.json](../phase4/manifest.json).

## Step 2 — testnet shell crates

Five crates were added: `gram-consensus`, `gram-mempool`, `gram-net`, `gram-node`, `gram-cli`.

- **Consensus:** four fixed validators, quorum three, non-aggregated individual ML-DSA-87 votes, deterministic proposals, distinct consensus contexts, locks, prevote/precommit and nil-vote round change, 8 MiB / 8-transaction caps, atomic state application through the core. No timestamps, coinbase, rewards, pairing or aggregation.
- **Mempool:** exact 547-byte statement and 223,007-byte proof checks, fixed transaction shape, fee/anchor checks, effect-ID dedup, nullifier/commitment conflict reservations, bounded verification queue and rate buckets, deterministic eviction. Only fully verified entries become block candidates.
- **Network:** bounded length-framed byte stream, separate ML-DSA validator envelope key registry/context, and an identity-free anonymous submission frame/endpoint. No libp2p, classical Noise or Ed25519 in the critical path.
- **Node:** production verifier boundary only, block proposal/validation/finalization, mempool and state. **CLI:** offline genesis, wallet, view-key, scan and status commands.

## Verification

Run in the shared Linux VM:

```text
cargo test -j 4 -p gram-consensus -p gram-mempool -p gram-net -p gram-node -p gram-cli
```

**32 tests passed, 0 failed:** consensus 9, mempool 11, net 5, node library 2, node integration 1, CLI 4. Evidence: [Phase 4 crate test log](../phase4/phase4-crates-tests.log).

The node integration test uses three honest validators (indices 0, 2, 3) and one Byzantine validator. It covers a signed invalid block and equivocal votes rejected with evidence retained, delayed nil vote and round change, an Alice-to-Bob shielded transaction with a real and a dummy input/output, dropped/duplicated/retransmitted proposal, 3-honest finality at height 1, Bob recovering value 900 while the dummy and an unrelated wallet return `NotMine`, mempool duplicate/conflict rejection, isolation and healing of node 0 without false finality, and a node restart from finalized snapshot followed by height-3 finality. Honest nodes agree on finalized hashes, state roots and tips at every checked height.

## Node dependency isolation

`cargo tree -p gram-node --edges normal,build` has **no** `risc0-zkvm` host/prover crate, `risc0-groth16`, `ark-*`, `rsa`, `rzup`, `gram-prover` or local prover binary crate. It reaches verification only through `gram-zk-verifier`, which uses `risc0-zkp`, `risc0-binfmt`, `risc0-circuit-recursion` and `risc0-core`. One transitive support crate named **`risc0-zkvm-platform`** is present via the accepted verifier stack; it is not the zkVM host/prover crate but the literal phrase “zero `risc0-zkvm` crates” is not true if that prefix is read to include it. This is recorded rather than silently excluded. Full tree: [tree-node.txt](../phase4/tree-node.txt).

## Honest limitations

- No real Gram proof was generated or accepted in the VM. The converter/native proof path is compiled and scripted but unexecuted; integration tests use a test-only marker verifier. A real proof acceptance run remains for Phase 5/native hardware.
- Networking is an authenticated framing API and deterministic in-memory harness, not a live node daemon, async runtime, persistent peer manager or WAL. CLI `status` is offline.
- Consensus covers deterministic round-robin proposer, locks and quorum/nil-vote handling, but not round-synchronization jumps, full Tendermint gossip/WAL or production timeout recovery. Snapshots persist finalized blocks and certificates, not provisional consensus/mempool state.
- P2P ML-DSA keys are separate but not yet part of the chain-ID preimage. Phase 4 domain/context spellings are local constants.
- The state root retains the testnet-only `O(N log N)` sorted-set construction. No load/soak benchmark was run. Equivocation is evidence-only, with no slashing/validator removal.

No Phase 5 packaging or native proof claim is made.
