# Phase 1 backend/hash-profile audit — RISC Zero v3.2.0 candidate

**Date:** 2026-12-25. **Status:** no pure SHA-256 succinct profile is available in the candidate. The default Poseidon2 profile is observed but **not accepted** by the frozen Gram specification. No accepted manifest exists.

## Pins inspected

- RISC Zero git tag `v3.2.0`, commit `31f6d18c3aac6032f2d1730f9886af3c2724ad6d`.
- Host crate `risc0-zkvm` 3.2.0.
- `r0vm` 3.2.0 and `cargo-risczero` 3.2.0 installed by rzup.
- Guest target built with the RISC Zero Rust toolchain for Rust 1.97.0.

## Finding 1 — verifier supports SHA-256, prover does not

The host verifier's default table registers `sha-256`, `poseidon2` and `blake2b` (`risc0/zkvm/src/receipt.rs`, `VerifierContext::default_hash_suites`). Source-level presence of SHA-256 control IDs does not make them usable by the prover.

The selected Cargo feature is `prove`. In `risc0/zkvm/src/host/server/prove/prover_impl.rs` the prove path asserts that the requested hash is Poseidon2:

```text
provided `ProverOpts` has unsupported `hashfn` value ...;
supported `hashfn` values are: "poseidon2".
```

The same restriction appears in the recursion prover construction. The recursion macro in `risc0/zkvm/src/host/recursion/prove/mod.rs` states that recursion programs support only Poseidon2. Therefore a `ProverOpts::succinct().with_hashfn("sha-256")` request is rejected before a receipt is produced. The installed `r0vm --help` text lists `sha-256` as a possible CLI value; the lab explicitly exercises that path rather than treating the help text as capability evidence.

The live IPC probe confirmed this:

```text
sha256_prove_ok=false
error=prove: provided `ProverOpts` has unsupported `hashfn` value of "sha-256";
supported `hashfn` values are: "poseidon2".
```

Consequence: the frozen target of SHA-256 for proof Merkle/transcript commitments with no Poseidon2 cannot be built end-to-end using this release. A mixed profile would require a supported prover and an exact inventory; the candidate instead has Poseidon2 as the practical succinct profile.

## Finding 2 — actual default profile

The default ProverOpts succinct hash is `poseidon2`. The proof commitments/transcript therefore use Poseidon2 over BabyBear in the reviewed release. RISC Zero's digest is 8 32-bit words (256 storage bits; eight BabyBear elements), commonly around 248 bits of candidate collision-relevant state. This is below Gram's Tier-M requirement and is not the approved SHA-256 target. It is retained only for the Phase 1 relation lab and benchmarks.

For an ideal `n`-bit digest, the generic quantum collision-search ceiling is about `2^(n/3)`:

- 256-bit SHA-256-style digest: about `2^85.3`;
- 248-bit poseidon2-style capacity: about `2^82.7`.

These are ceilings, not proofs of a complete forgery path. The backend's claimed 96–99-bit classical target is also model-dependent. Neither meets a 128-bit post-quantum claim.

## Consequence for admission

The approved specification requires an explicit hash-profile manifest and forbids silent fallback. This audit:

- **rejects** an assertion that pure SHA-256 succinct proving is available;
- records the Poseidon2 succinct profile as the only observed candidate, without marking it accepted;
- keeps the accepted-profile gate open;
- does not authorise Phase 2 or any production use.

To proceed, choose one of: an upstream-supported pure SHA-256 proof profile (with evidence), a Gram-specific mixed profile that names every Poseidon2 object and supplies an independent algebraic-hash analysis and audit, or a replacement proof backend. Any of these is a protocol/backend revision, not a benchmark result.

## Lab mode actually requested

`ProverOpts::succinct().with_hashfn("poseidon2")`, using the released `risc0-zkvm` crate. The host wrapper rejects every variant except `InnerReceipt::Succinct`, then verifies with pinned `GRAM_PHASE1_GUEST_ID` and release verifier parameters. The `hashprobe` subcommand requests SHA-256 and records the resulting error. The one Poseidon2 proof smoke attempt was killed by the VM OOM killer before producing a receipt, so there is no measured proof to present as a profile benchmark. Any future poseidon2 measurement must be labelled **unaccepted hash profile / research benchmark**, not an approved Gram proof suite.
