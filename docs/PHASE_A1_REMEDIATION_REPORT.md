# Phase A1 red-team remediation report

**Branch:** `pow-stage0-spec`. **Scope:** `gram-pow/src/lib.rs` and clarification-only pinning in `docs/GRAM_POW_STAGE0_SPEC.md`. No frozen verifier/relation/guest file, existing crate, or `PINNED_GUEST_IMAGE_ID` changed. No Cargo clean, r0vm proving or A2 work was performed.

## Findings fixed

| Finding | Fix | Regression evidence |
|---|---|---|
| CRITICAL-1 recursive tx root | Split is now `len.next_power_of_two() >> 1`, always a power of two strictly smaller than `len` for `len>1`. | `tx_root_matches_independent_nonrecursive_reference_for_0_through_16_leaves` compares every `n=0..=16` with an independent bottom-up odd-tail-carry implementation. |
| CRITICAL-2 forged ExitClaim | `validate_turnstile_exit` now takes `g_pool0`, both expected commitments, both openings and both ciphertexts; rejects equal commitments, recomputes both `note_commitment(g_pool0,0,0,value,A,rho,rcm)` and requires exact matches; enforces positive checked total and zero output[1]. | Exit test mutates a commitment while keeping the matching openings/local ciphertext; rejects it, duplicate commitments, non-zero output[1] and all-zero value. |
| HIGH-1 duplicate coinbase commitment | Reject equal coinbase output commitments before leaf insertion. | `coinbase_rejects_duplicate_commitments_and_height_zero`. |
| MEDIUM-1 genesis/zero reward | `validate_coinbase` rejects header height 0 with `HeightZero` and rejects a non-positive total reward. | Same regression test plus existing reward boundary tests. |
| MEDIUM-2 codecs/genesis | Added exact canonical 4,129-byte `CoinbaseV1::encode/decode/coinbase_id`, exact 136-byte `ExitOpening::decode` and 272-byte/two-entry `decode_exit_openings`; added full-field `validate_genesis_header` and deterministic least-nonce `mine_genesis_header`. | Canonical codec/ID, version/trailing-length tests; opening codec roundtrip/truncation/trailing tests; genesis field rejection tests. Genesis mining is a native PoW operation and is not run in ordinary VM tests. |
| LOW-1 output[1] zero | `validate_turnstile_exit` and spec §5.2 require exactly `[0u8;1852]` for `outputs[1].ct`. | Non-zero last byte rejection in exit test. |
| LOW-2a MTP convention | Spec §3.5 pins even-length upper median `sorted[len/2]`; tests cover even lengths. | MTP test includes 4- and 6-element lists. |
| LOW-2b chain name truncation | `derive_chain_id` and `mainnet_chain_id` return `Result<Hash,PowError>` and reject names longer than `u16::MAX` bytes. | Chain-ID test passes a 65,536-byte name and gets `NetworkNameTooLong`. |
| LOW-2c PoW API domain guards | `argon2d_profile` rejects header `g` bytes different from the supplied `g`; `Header::pow_tag`/`meets_pow` reject version other than 1 before hashing. | Profile test checks `ChainIdMismatch`, `WrongVersion` for both APIs. |
| LOW-2d self-referential ASERT oracle | The closure was removed; all seven spec hex targets are directly hardcoded and compared through the integer representation. | `asert_rev1_vectors_and_block1_anchor`. |

The canonical coinbase body is `version u8 || height u64 || subsidy u64 || fees_total u64 || output0 || output1`, with each output `value u64 || A[64] || rho[32] || rcm[32] || C[64] || ct[1852]`: 25 + 2×2,052 = **4,129 bytes**. `coinbase_id = H_tag("gram/v0/coinbase-id", canonical_bytes)`. Fixed arrays and exact total length leave no valid encoding with a non-1,852-byte ciphertext or trailing bytes.

## Results

- `cargo test -j 4 -p gram-pow`: **15 passed, 0 failed** (was 11).
- `cargo test -j 4 --workspace`: **115 passed, 0 failed**.
- `cargo tree -p gram-pow -e normal,build`: 38 lines, no forbidden verifier/prover/RISC Zero/libcrux/ML-DSA/classical-PK crate.
- No native-host Argon2d rerun or proof run was performed from the VM; previous independent Antigravity median remains 5.075 ms, and the prepared native gateway is unchanged.

Evidence: [unit tests](../phase4/pow-a1fix-unit-tests.log), [workspace tests](../phase4/pow-a1fix-workspace-tests.log), [dependency tree](../phase4/pow-a1fix-tree.txt).

Stop for Antigravity's fast Phase A1 sign-off before A2.
