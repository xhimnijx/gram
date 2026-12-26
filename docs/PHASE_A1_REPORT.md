# Phase A1 — PoW baseline implementation report

**Branch:** `pow-stage0-spec`. **Status:** Phase A1 implementation complete for independent Antigravity review; stopped before A2. No `cargo clean`, `r0vm` proving, Phase A2 state/storage work or PoW node integration was performed.

## Specification baseline

- `4b0fc959e48b86cc78b7b6837ce627d0e1bf8196` — Rev 1: no MTP-coupled consensus future cap; Block-1-anchored ASERT with `D>=0 -> MAX_TARGET` and negative E clamp `-244*2^32`; ciphertext-prefix binding of `TurnstileExit`; path-compressed nullifier radix tree; `h_create`/`h_current` maturity notation.
- `12015f485e800c4650664c563590d384aef81e7f` — implementation compatibility correction: Argon2 associated data is the first **32 bytes** of `H_tag("gram/v0/pow/ad",[g])`, not 64. The pure-Rust `argon2 0.5.3` `AssociatedData` limit is 32 bytes; salt remains 32 bytes and both still bind `g`. No consensus value changes for a given `g` beyond following this corrected profile.

## Implemented: new `gram-pow` crate

Pure Rust; depends on `argon2 0.5.3`, `blake2`, `sha2`, `num-bigint`, `gram-note`, `gram-types`, `hex`. It has no verifier/prover, RISC Zero, libcrux, ML-DSA, RSA, EC, pairing or classical public-key dependency. `cargo tree -p gram-pow -e normal,build` is 38 lines and has no forbidden crate name.

- Exact canonical **316-byte** `Header` encode/decode, fixed version 1, SHA-512 block ID, 316-byte header as Argon2 password.
- **Argon2d v1.3**, `m=8192 KiB`, `t=1`, `p=1`, output 32, no secret; salt and AD derived from `g`; no Argon2id or serialization framing.
- **Block-1-anchored integer ASERT**: block 1 max target; for `h>=2`, `D=t_parent-t1-(h-2)*120`; `D>=0` short-circuits to max; negative exponent uses the frozen Q32 cubic constants and clamp `[-244*2^32,0]`; floor arithmetic via checked `i128` and `BigUint`, no floats.
- `MAX_TARGET=2^244-1`, target validation, per-block `floor(2^256/(target+1))` work, saturating cumulative u256 addition and deterministic work tie-break.
- **MTP-only deterministic timestamp lower bound** (11-block upper median, strict `>`); no MTP-coupled upper bound. Local future policies `+600 s` relay and `+7200 s` maximum, both against adjusted wall-clock only.
- Emission: genesis 0; `5,000,000,000 >> min((h-1)/1,051,200,6)` atoms; permanent era-6 tail `78,125,000`; pre-tail total `103,477,500 GRAM`.
- `CoinbaseV1`: two public openings, exact subsidy/fees/sum checks and note-commitment recomputation using `g_pool0=H_tag("gram/v0/pool-context",[g,0])`.
- Transaction-kind binding without guest changes: `Normal` rejects the reserved `GRAM/V0/EXIT\0\0\0\0` prefix; `TurnstileExit` requires the exact 16-byte magic, `ct[16..80]=H_tag("gram/v0/exit-openings", canonical_272-byte_openings)`, zero `ct[80..1852]`, and positive checked exit total. The same bytes are already committed through `Hct_0` in the frozen 547-byte statement.
- RFC-6962-style split Merkle tx root over domain-separated tx leaves.

## Regression and conformance evidence

Command: `cargo test -j 4 -p gram-pow` — **11 passed, 0 failed**. Coverage includes:

1. **Official RFC 9106 §5.1 Argon2d v1.3 test vector**: password `01×32`, salt `02×16`, secret `03×8`, AD `04×12`, `m=32 KiB,t=3,p=4`, expected tag `512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb`. Passed.
2. Normative Gram Argon2d profile is deterministic and changes when `g` changes (salt/AD binding).
3. Exact 316-byte header roundtrip and wrong-length rejection.
4. Validator-free chain ID and distinct pool contexts.
5. All seven ASERT table vectors, Block-1 anchoring and nonnegative clamp; block-1 max target.
6. MTP only enforces strict lower bound; an on-time block above `MTP+600` is valid; wall-clock relay/max future bounds are MTP-independent.
7. Work arithmetic and saturation.
8. Every emission era boundary, tail, and exact pre-tail total.
9. Coinbase public-opening sum and commitment validation, including a mutation rejection.
10. Exit ciphertext magic/digest/zero tail and positive-value rules; Normal rejects exit prefix; changed openings reject; zero exit total rejects.
11. Deterministic tx-root domain separation.

Full workspace command: `cargo test -j 4 --workspace` — **111 passed, 0 failed** (37 result groups; previous 100 plus 11 gram-pow). Evidence: [pow-a1-workspace-tests.log](../phase4/pow-a1-workspace-tests.log), [pow-a1-tree.txt](../phase4/pow-a1-tree.txt).

## Native hardware gate prepared, not executed

- [argon2_profile_bench.rs](../gram-pow/examples/argon2_profile_bench.rs) hashes the exact 316-byte header/profile once for warm-up then 21 timed samples, prints the tag and median, and exits nonzero unless median `<10 ms`.
- [benchmark-pow-native.sh](../scripts/benchmark-pow-native.sh) runs the gram-pow tests and that release benchmark on a native host, then invokes the existing `scripts/benchmark-native.sh` for the real 223,007-byte Gram proof and canonical verification. Set `GRAM_SKIP_PROOF=1` to measure Argon2d alone. Neither script is run inside the VM.
- No native performance result is claimed from the QEMU VM. No real Gram proof was generated here.

## Invariants preserved and remaining scope

`gram-zk-verifier/`, `relation/`, `methods/guest/`, all existing core/phase4 crates and `PINNED_GUEST_IMAGE_ID=[1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382, 3352463741, 1645606516]` are untouched. The only prior-crate change is adding `gram-pow` to workspace membership; `Cargo.lock` gained Argon2/password-hash and gram-pow entries.

Phase A1 is a PoW primitives/validation crate only. It does not yet wire the new block/coinbase kinds into `gram-node`, does not implement the redb/state trees/undo/turnstile ledger (A2), wallet/mempool reorg logic (A3), or async IBD/RPC transport (A4). The native `<10 ms` Argon2d measurement and first real proof remain host gates. Stop for Antigravity review.
