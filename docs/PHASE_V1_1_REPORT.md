# Phase V1-1 report: `gram-circuit-v1`

## Scope and status

Implemented a new workspace crate `gram-circuit-v1` (no changes to
`gram-pow`, `gram-storage`, `gram-wallet`, `gram-mempool`, `gram-zk-verifier`,
`relation`, or `methods`). The crate has `#![forbid(unsafe_code)]` and contains:

- the canonical 345-byte `StatementV1` codec, its 88-element public-value
  vector and statement invariants;
- the exact native `relation_v1` differential oracle over all 2-in/2-out
  constraints (Poseidon1 openings, depth-32 Merkle paths, nullifiers,
  dummy rules, u16 limb/u64 conservation, fee range, full ciphertext
  binding);
- one auditable round-level Poseidon1-24 AIR over KoalaBear, its deterministic
  trace generator, and a production `HidingFriPcs` prover/verifier;
- a canonical, bounded binary `ProofV1` codec and panic-safe
  `verify_spend_v1`;
- release tests and an ignored five-run release benchmark.

All release tests and the benchmark listed below were run on the VM
(`/home/gram/gram`, branch `pool-v1`, rustc/cargo 1.97.0) with
`cargo -j4 -p gram-circuit-v1 --release`.

## Spec corrections and disclosed deviations

1. **KoalaBear modulus hex typo.** The draft spec wrote
   `p = 2^31 - 2^24 + 1 = 0x7f800001`; the decimal expression equals
   `0x7F000001`, which is the modulus used by `p3-koala-bear = 0.8.0`
   (`KoalaBear::ORDER_U32`). All canonical word checks use `0x7F000001`.
2. **`MAX_PROOF_V1_BYTES` raised to 524288.** With full 64-byte SHA-512
   Merkle digests, the exact FRI parameters, and 40 queries, p3-0.8's
   pruned multi-opening proofs do not fit 262144 bytes: the Merkle digests
   alone are roughly 4000 x 64 bytes (~260 KB). This is not a fixed
   per-configuration inefficiency that higher Merkle caps remove (with 40
   queries, a higher cap mostly adds commitment digests; measured structures
   for cap 6/5 and cap 0 are in the test output/report notes). Raising the
   codec limit to 524288 (512 KiB) keeps the full 64-byte SHA-512 outer
   digest and the exact FRI parameters. The draft spec should be amended
   accordingly. **This is an explicit deviation from the draft constant
   `262144`; it was authorized by the lead.**
3. **FRI folding MMCS.** `FriMmcs = ExtensionMmcs<KoalaBear, Challenge,
   ValMmcs>` wrapping an independently OS-seeded `MerkleTreeHidingMmcs`
   (the standard p3 pattern). Both the trace/quotient commitment and the FRI
   folding commitment are therefore made by hiding salted SHA-512 Merkle
   trees, and `assert_hiding_configuration` checks the concrete MMCS types
   with `TypeId` at runtime. A direct `MerkleTreeHidingMmcs<Challenge, ...>`
   would need a custom challenger because p3-0.8's `SerializingChallenger32`
   implements `CanObserve<MerkleCap<F, ...>>` only for prime base fields.
4. **Merkle cap heights are 0** (single root commitments) for both MMCSes.
   This minimizes the p3 pruned-multi-opening proof for 40 queries at these
   tree depths and keeps the encoded proof comfortably below 512 KiB.
5. **SALT_ELEMS = 4** for the base-field hiding MMCS: 4 x 31 = 124 bits of
   leaf hiding, matching the quartic challenge field's ~124-bit security.
6. **Statement/domain absorption.** The production `SpendChallenger` is
   `SerializingChallenger32<KoalaBear, HashChallenger<u8, Sha512Hash, 64>>`
   with full 64-byte SHA-512 output. Before calling p3 `prove`/`verify`, the
   config is built with a challenger whose SHA-512 input buffer already holds
   `b"gram/pool-v1/statement"` followed by the exact 345 canonical bytes.
   p3-0.8's STARK transcript then seeds its own 0.8 `DomainSeparator` into
   the same sponge, so these bytes are hashed into every first challenge and
   all commitments. The unmodified slice test rejects a proof under a
   different statement, and all 8 production public-input mutations reject.
   This is a prefix binding to the upstream 0.8 transcript rather than a
   replacement flat transcript.
7. **Security figures are reported, not overclaimed.** `p3-security` is run
   from `fresh_pcs` via `assert_security_floor` and rejects any configuration
   whose conjectured total is below 100 bits. The configured instance reports
   conjectured 105 bits, proven unique-decoding 53 bits and proven
   list-decoding 79 bits (see below). The proven figures are below 100; the
   spec's acceptance floor is on the conjectured total.

## Field, Poseidon1 and AIR

- Base field KoalaBear; challenge field
  `BinomialExtensionField<KoalaBear, 4>`.
- In-circuit Poseidon1 is the exact textbook Poseidon1-24: width 24,
  rate 12, capacity 12, cubic S-box, 4+23+4 rounds, round constants
  `KOALABEAR_POSEIDON1_RC_24`, circulant MDS first column from
  `MDSKoalaBearData::MATRIX_CIRC_MDS_24_COL`. A unit test proves the
  textbook rounds equal the `default_koalabear_poseidon1_24` optimized
  permutation, and another checks the manual sponge block against it.
- Domain-separated sponge: capacity tags at state[12] = D and state[13] =
  input count, rate blocks added to state[0..12], one Poseidon1 permutation
  per block (at least one block).
- Trace: fixed height **16384** (`2^14`), width **130** field elements.
  386 absorb blocks x 32 rows = 12352 block rows (31 round transitions plus
  one output row per block), followed by 20 limb-decomposition rows and 3
  inverse-check rows (nf distinctness, cm_out distinctness, fee nonzero);
  the remaining rows are padding. There are **103** public periodic columns
  of length 16384 (round constants/types, block starts/ends, selector masks,
  path shift rows, input-region flags, etc.).
- Constraint families: textbook round transitions (full and partial),
  sponge absorb/hash-start resets, zero padding and H_POOL version element,
  16-bit Boolean limb decomposition of 16 value limbs and 4 public fee
  limbs, binary-carry u64 conservation (sumIn = sumOut + fee, top carries
  omitted so must be zero), fee limbs 2/3 zero and nonzero inverse check,
  public g_pool1/anchor/nf/cm_out/ct_digest bindings, dummy Boolean and
  dummy*v_in=0, non-dummy root==anchor, Merkle left/right swap with a
  32-bit path-bit shift register, byte-pack range checks (1255 x 24-bit,
  3 x 8-bit), H_CT binding through all 1248 packed input elements, and
  prover-chosen-coordinate inequalities for nf_0!=nf_1 and
  cm_out_0!=cm_out_1 using witness inverses.
- Symbolic inference in `p3-security`: **545 constraints**, max constraint
  degree **4**, **8** quotient chunks (includes the ZK split), **340**
  batched functions. No preprocessed trace is used.

## PCS, FRI and outer hashing

- `HidingFriPcs<KoalaBear, Radix2Dit<KoalaBear>, ValMmcs, FriMmcs, StdRng>`.
- `ValMmcs = MerkleTreeHidingMmcs<KoalaBear, u64, Sha512Hash,
  CompressionFunctionFromHasher<Sha512Hash,2,8>, StdRng, 2, 8, 4>`;
  `FriMmcs = ExtensionMmcs<KoalaBear, Challenge, ValMmcs>` (second,
  independently OS-seeded instance with the same hasher parameters and
  cap height 0).
- Exact FRI parameters: `log_blowup=3`, `log_final_poly_len=0`,
  `max_log_arity=1`, `num_queries=40`, `batch/commit/query` proof-of-work
  = 20 bits each. `num_random_codewords=4` (equals extension dimension).
- Each proof gets fresh OS CSPRNG seeds (`rand 0.10` `SysRng` ->
  `StdRng::try_from_rng`) for the hiding wrapper and for each hiding MMCS.
  Prover data is single-use upstream; repeated proofs are distinct
  (asserted in tests).
- Outer hash: pure-Rust SHA-512 (`sha2` 0.10). Leaf hashers: KoalaBear rows
  as canonical 4-byte LE words; extension rows as four base coefficients
  each; compression over raw 64-byte child digests split into 8 u64 LE
  words. Fixed domain-separation strings tag val-leaf, challenge-leaf,
  compression and byte-stream hashing.
- Outer digest: `[u64; 8]` = the full 64-byte SHA-512 output (512 bits,
  ~256-bit classical collision, ~170-bit BHT quantum collision). Fiat-
  Shamir uses full 64-byte SHA-512 state via
  `HashChallenger<u8, Sha512Hash, 64>` + `SerializingChallenger32`.
- Hiding budget: mask height 16384 >= upstream budget
  `2*(num_queries + extension_degree*opening_points)` = 96 for trace's two
  opening points.

## Native relation (`relation_v1`)

`WitnessV1` carries raw canonical fields for every witness item so hostile
values (non-Boolean bits/dummy, out-of-range limbs, huge fee) are
representable. `relation_v1` checks statement invariants, H_POOL vs public
g_pool1, H_ADDR vs witness pk_in, H_NOTE for both inputs and outputs,
unconditional H_NF vs public nullifiers, dummy/path-bit Booleanity, all 32
Merkle levels per input (including dummy inputs), non-dummy root vs anchor,
dummy v_in zero, 16-bit value/fee limb ranges, fee high limbs zero and fee
nonzero/equal to the statement, exact u128 conservation with no 64-bit
overflow, and H_CT over both full 1852-byte ciphertexts. `relation_v1`
returns structured errors.

## Canonical `ProofV1` codec

- Frame: magic `GRAMV1P\0` (8 bytes), version 1, u32 LE payload length;
  exact total length required; empty/truncated/trailing/oversized inputs are
  clean errors.
- All KoalaBear words must be `< ORDER_U32`; all Challenge words are four
  such words; digests are 8 raw u64 LE words (SHA-512 output).
- All variable or top-level lists are length-prefixed and bounded before
  allocation (queries=40, rounds, matrices, caps, pruned digests <=640).
  Fixed-shape inner vectors (opened rows, salt rows, hidden values, sibling
  values) have frozen widths derived from the configuration and are
  decoded only after a remaining-bytes check; no untrusted count drives
  their allocation. Caps and every fixed vector count are checked against
  the exact expected value; pruned-digest lists are length-prefixed and
  bounded.
- `verify_spend_v1` validates statement invariants, re-encodes the canonical
  345 bytes, recomputes the 88 public values, rebuilds the SHA-512
  challenger with domain+statement preloaded, then runs real
  `p3_uni_stark::verify` inside `catch_unwind` and converts any failure or
  panic to `VerifyError`.

## Tests (release)

The final independent `cargo test -j4 -p gram-circuit-v1 --release` rerun (full command, VM):

```text
running 16 tests
... 13 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 325.13s
```

Ignored: `benchmark_five_runs`, `debug_honest_failures`, `debug_proof_structure`.
The successful suite includes a real two-real proof of **328161 encoded bytes**
at the final configuration (proof size varies with the transcript-sampled
 query indices; see the independent benchmark range 322337..331233 bytes),
its decode/encode round-trip, repeat-proof distinctness, two verification
passes, 8 public-input mutation rejections, 1-real+1-dummy prove/verify,
TurnstileExit-bound prove/verify, and the full hostile-witness and codec
suites.

Tests include:

- native textbook Poseidon1 == p3 optimized permutation; sponge sanity;
- program shape/pack-count checks;
- honest 2-real and 1-real+1-dummy relation + targeted AIR row checks;
- real hiding proofs: two-real prove/verify twice (distinct bytes), all 8
  public-input mutations rejected, 1-real+1-dummy prove/verify,
  TurnstileExit-layout ciphertext binding prove/verify, 2-dummy invalid
  witness rejected before proving and AIR conservation failure;
- all hostile witnesses from the task (conservation, vout=vin+p wraparound,
  fee=0, fee=2^32, dummy=1 with vin=1, dummy=2, invalid sibling,
  non-Boolean path bit 2, wrong sk, nf0==nf1, cmout0==cmout1) rejected by
  `relation_v1` and at the targeted AIR row;
- ProofV1 codec: canonical round-trip, header corruption, every sampled
  truncation/trailing case, noncanonical field words (p, u32::MAX),
  forged huge counts at multiple positions, and 128 whole-proof bit flips
  with zero panics (any flip that still decodes fails verification);
- `security_breakdown_meets_floor`.

## Release benchmark

The final independent rerun of the unchanged production configuration produced
the following measured values (the earlier worker run was in the same VM
configuration and is not used for the final headline):

`cargo test -j4 -p gram-circuit-v1 --release tests_v1::benchmark_five_runs -- --ignored --nocapture`
on the VM (2-real witness, seed 131):

```text
bench run=0 rows=16384 cols=130 proof_bytes=322337 prove_ms=62140.6 verify_ms=220.9 peak_rss_mb=402.1
bench run=1 rows=16384 cols=130 proof_bytes=331233 prove_ms=64339.8 verify_ms=255.1 peak_rss_mb=405.6
bench run=2 rows=16384 cols=130 proof_bytes=324705 prove_ms=72478.0 verify_ms=228.6 peak_rss_mb=453.5
bench run=3 rows=16384 cols=130 proof_bytes=324129 prove_ms=66649.8 verify_ms=194.2 peak_rss_mb=453.7
bench run=4 rows=16384 cols=130 proof_bytes=326241 prove_ms=80214.7 verify_ms=222.5 peak_rss_mb=453.8
SUMMARY rows=16384 cols=130 proof_bytes=322337 median_prove_ms=66649.8 median_verify_ms=222.5 peak_rss_mb=453.8
p3-security constraints=545 max_degree=4 quotient_chunks=8 batched_functions=340
conjectured_bits=105 proven_unique_bits=53 proven_list_bits=79 proven_bits=79
```

Full p3-security term breakdown (bits; the minimum term is the total):

| term | conjectured | proven UDR | proven LDR |
|---|---:|---:|---:|
| air-composition | 114.91 | 114.91 | 103.44 |
| deep-ali | 105.83 | 105.83 | 94.36 |
| low-degree-test (query/commit) | 137.97 / 126.00 | 53.20 | 79.97 |
| batch-combination | 117.59 | 117.59 | 83.28 |
| commitment-collision | 256.00 | 256.00 | 256.00 |
| **total (minimum)** | **105** | **53** | **79** |

`OUTER_COLLISION_RESISTANCE_BITS=256` is the classical collision strength of
the full 512-bit SHA-512 Merkle digest; its BHT quantum-collision capacity is
~170 bits. `fresh_pcs` calls `assert_security_floor`, which runs
`p3_security::stark::{conjectured,proven}_security_report` through
`StarkSecurityParams::from_air` with the actual `SpendAir`, and rejects the
configuration if conjectured bits < 100. Peak RSS is the process lifetime
high-water mark (`VmHWM`); it grows from ~402 MB to ~455 MB across the runs
due to retained allocator state.

The 64-byte-digest proof measured 328161 bytes in the full test (322337..331233
in the five benchmark runs), below the raised 524288-byte cap. For reference,
an otherwise-identical 48-byte-truncated digest run produced 257329 bytes and
also verified, but truncation was rejected by the lead in favour of full
SHA-512 digests plus the raised cap.

## Honest limitations

- The proof-size cap is raised to 512 KiB as disclosed above; it is not the
  draft 262144-byte value with 64-byte SHA-512 digests.
- FRI MMCS is an extension-field lift of the hiding Merkle-tree MMCS, not a
  second direct `MerkleTreeHidingMmcs<Challenge, ...>` value.
- Only the conjectured p3-security total is enforced at >=100 bits; the
  proven-regime figures reported by p3-security are lower (UDR 53, LDR 79
  in the current instance) and are not claimed as >=100.
- Statement binding is a preloaded prefix to the upstream 0.8 transcript
  sponge, not a custom flat transcript; this was verified empirically with
  changed-statement rejection.
- The native relation and AIR/trace generator are exercised by the tests
  above; no external audit has been performed. The crate is not wired into
  wallet/mempool/storage (out of scope by task).
