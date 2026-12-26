# Phase 4 red-team remediation report

All confirmed findings were addressed on `phase4-consensus`. No `cargo clean`, `r0vm` proving, or Phase 5 work was performed. The complete workspace test command was `cargo test -j 4 --workspace`: **100 tests passed, 0 failed**.

| Finding | Remediation | Regression evidence |
|---|---|---|
| CRITICAL-1 verifier panic | `CanonicalProof::decode`, `validate_shape` and `MerkleProof::verify` reject unreduced BabyBear words `>= 0x7800_0001` in control IDs and control-proof siblings before `hash_pair`. New `NonCanonicalFieldElement` error. | Three new verifier tests; full verifier suite passes and still uses no classical/prover crates. |
| HIGH-1 lock split | Added locked/valid block+round; current-round polka updates lock, higher-round valid_round polka unlocks, unproven valid_round cannot. | consensus engine tests; four-validator lock-unlock fixture. |
| HIGH-2 self-conflicting proposer | `Consensus::propose` and `Node::create_proposal` re-propose the valid/locked block with signed `valid_round`; conflicting proposal rejected. | consensus and node integration tests. |
| HIGH-4 round desync | Verified future-round votes are retained in bounded per-round storage; two distinct validators advance round while preserving locks/valid/pending state. Older rounds are bounded too. | consensus future-vote and node skip/finality tests. |
| MEDIUM-1 pending commit | Pending commit survives timeouts, round changes and skips until matching block arrives. | consensus and node pending-commit tests. |
| HIGH-3 mempool wipeout | Unverified pending work is isolated from verified `Accepted`; unverified input never evicts verified entries; eviction only after verified higher-fee admission. | mempool tests. |
| MEDIUM-2a conflict griefing | No reservation for queued entries; conflicts checked against accepted effects; atomic reservation only on verified promotion. | mempool tests. |
| MEDIUM-2b queue leak | Job begin/finish/removal/pruning scrub queue entries; synchronous paths cannot orphan txids. | mempool tests. |
| MEDIUM-3 proposal re-verification | Duplicate already-validated `(height,round,block_hash)` returns before state clone/verifier; pending cached block also skips revalidation. | node CountingVerifier integration test. |
| MEDIUM-3 envelope replay/domain | `ValidatorEnvelope` binds `chain_id` and per-sender monotonic `seq`; verifier requires expected chain and replay tracker; session consumes sequences only after successful verification. | net tests and migrated node harness. |
| MEDIUM-4 scan oracle | All post-decapsulation failures collapse to `NotMine`; detailed variants only in test-only helpers. Padding/digest/address checks use subtle constant-time operations; all addresses are processed without early return. | wallet oracle-uniformity/tamper tests. |
| LOW-1 CLI bounds/secrets | Checked address-count arithmetic capped at 64 in view/scan. Added zeroize and zeroize-on-drop to secret key/view structs, redacted Debug, zeroization of derived keys/shared secrets/plaintext buffers. | crypto/wallet/CLI tests. |
| Defense in depth | Branchless path child selection; guest enforces input-nullifier and output-commitment uniqueness internally; `gram-crypto` default features are now empty. | varied-index executor cycles; guest selftest; explicit-feature builds. |

## Updated guest

- **New `PINNED_GUEST_IMAGE_ID`:** `[1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382, 3352463741, 1645606516]`
- **Hex:** `53a2cc7445b9369a246ecc7de6c60b5b9c22521e7eed33677d89d2c774f61562`
- **ELF SHA-256:** `e0cb4a4bbb6a012b133f949023888d9ec26fb58f1b98beb14e8c21ce4f2e55e2`

Executor-only IPC cycles after the branchless/uniqueness hardening:

```text
real_indices_0_1      4273422 cycles, 5 segments
mixed_indices_0_1     4273422 cycles, 5 segments
mixed_indices_0_0     4273422 cycles, 5 segments
mixed_indices_0_AAAA5555 4273422 cycles, 5 segments
equal=true
```

All four runs matched their expected raw 547-byte journal. No proving was run.

## Final checks

- Full workspace: **100 passed, 0 failed** ([log](../phase4/remediation-full-workspace-tests.log)).
- Python reference oracle: PASS, statement 547 bytes, vectors SHA-256 `1066882aca2bee35133995b4216de52cd56662ddf6900d3f703512098a411a0a`.
- `cargo tree -p gram-node -e normal,build`: no `risc0-zkvm` host/prover, `risc0-groth16`, `ark-*`, `rsa`, `rzup` or `gram-prover`; the accepted verifier's transitive `risc0-zkvm-platform` support crate remains ([tree](../phase4/remediation-tree-node.txt)).
- Proposal wire version is now v1 because `valid_round` is signed; vote/certificate version remains v0. This is an explicit wire change for Track B. Bounded vote logs (>64 past, >32 future) were added to prevent memory abuse.
- Remaining limits: no native real Gram proof was produced; zeroization cannot cover compiler spills or secret copies internal to pinned libraries; no statistical timing proof was run; no live async daemon/WAL/load soak was added. These are not claimed fixed by the regressions.
