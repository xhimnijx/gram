# Gram Tier-T Poseidon2-over-BabyBear Succinct Proof Manifest

**Manifest ID:** `gram-tier-t-poseidon2-v1`  
**Status:** Accepted for the **Tier-T research profile only**; Tier-M is **not** satisfied.  
**Date:** 2026-12-25  
**Normative basis:** [[docs/GRAM_STAGE_0_REV3|Stage 0 Revision 3]] and the companion [[docs/GRAM_STAGE_0_REV3_1_ADDENDUM|Stage 0 Revision 3.1 Addendum]]  
**Backend pin:** RISC Zero `v3.2.0`, commit `31f6d18c3aac6032f2d1730f9886af3c2724ad6d`

This manifest fixes the accepted **Tier-T research** proof/hash profile for
Gram. It records every Poseidon2-over-BabyBear object in the default succinct
proof path, separates the SHA-256 claim/journal objects from the
proof-transcript commitments, gives a reproducible derivation of the allowed
control root, and states the exact security accounting and its limits.

It is **not** a Tier-M acceptance, not a claim that the exact Poseidon2
instance or Fiat–Shamir composition is algebraically secure, and not a
production-readiness claim. Tier-M's ≥384-bit collision-relevant commitment
gate and its proof, ZK, QROM and audit obligations remain unresolved mainnet
blockers. SHA-256 composite receipts (Option A) are rejected separately; see
the decision record in [[docs/GRAM_STAGE_0_REV3_1_ADDENDUM|the addendum]].

All source references use the pinned upstream tag. `ZKVM`, `ZKP`, `REC`, `RV`,
`BINFMT`, `CORE`, and `PLATFORM` abbreviate the corresponding `src/` trees:

| Tag | Upstream source root |
|---|---|
| `ZKVM` | `risc0/zkvm/src` (`risc0-zkvm` 3.2.0) |
| `ZKP` | `risc0/zkp/src` (`risc0-zkp` 3.0.6) |
| `REC` | `risc0/circuit/recursion/src` (`risc0-circuit-recursion` 4.2.0) |
| `RV` | `risc0/circuit/rv32im/src` (`risc0-circuit-rv32im` 4.2.0) |
| `BINFMT` | `risc0/binfmt/src` (`risc0-binfmt` 3.0.6) |
| `CORE` | `risc0/core/src` (`risc0-core` 3.0.2) |
| `PLATFORM` | `risc0/zkvm/platform/src` (`risc0-zkvm-platform` 2.2.3) |

## 1. Profile and wire binding

The default v3.2.0 succinct prover uses `hashfn = "poseidon2"` for both
PCS/Merkle commitments and Fiat–Shamir. The zkVM host prover rejects any other
hash (`ZKVM host/server/prove/prover_impl.rs:76-81,253-258`), the rv32im
segment verifier rejects any other hash and hard-codes Poseidon2
(`ZKVM receipt/segment.rs:104-110`; `RV lib.rs:79-81`), and the succinct
parameter constructor derives its control root with Poseidon2
(`ZKVM receipt/succinct.rs:354-398`). Verifier-registry SHA-256/BLAKE2b
entries are not prover profiles.

Gram's consensus proof codec is the fixed-width canonical v1 format defined in
`gram-zk-verifier/src/canonical.rs`. The profile ID is `1`
(`HASH_PROFILE_POSEIDON2_BABYBEAR_V320`), format version is `1`, and the proof
must be exactly **223,007 bytes**:

```text
magic[8]             = "GRAMZKP\0"
format_version[1]    = 1
hash_profile[1]      = 1  (this manifest)
seal_word_count[4]   = 55,667  (u32 little-endian)
seal[222,668]        = 55,667 u32 little-endian words
control_id[32]       = 8 u32 little-endian
claim_digest[32]     = 8 u32 little-endian
control_index[4]     = u32 little-endian, < 256
control_depth[1]     = 8
control_siblings[256] = 8 digests x 8 u32 little-endian
```

All multi-byte integers are little-endian. The decoder rejects every other
total length, seal count, depth, index, magic, version or profile, and rejects
any trailing byte. The proof does not carry `ReceiptMetadata`, `hashfn`,
`verifier_parameters`, a journal, a statement, an image ID, or a caller-chosen
hash suite. The trusted image ID and the complete canonical statement bytes
are supplied to `verify_canonical`; the statement is hashed byte-for-byte as
the journal, with no trimming, implicit padding or extra tag. Track A retains
responsibility for strict framing of its finalized `gram/v0/statement` bytes
before passing them to this adapter.

Pinned verifier constants for profile ID 1:

| Constant | Value |
|---|---|
| Control root (`ALLOWED_CONTROL_ROOT`) | `361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775` |
| `inner_control_root` | `None` (equals control root) |
| Proof system | `RISC0_STARK:v1__` |
| Recursion circuit info | `RECURSION:rev1v1` |
| Recursion trace height | `RECURSION_PO2 = 18` (fixed 2^18 rows) |
| Allowed-control tree depth | 8 |
| Seal word count | 55,667 (`u32` words) |
| Upstream verifier-parameters SHA-256 fingerprint | `d6f799c1857ba2e9471f6eaae59ddea2e2763c2cc9489429ae4ef10b073dd5c2` |
| Max canonical proof bytes | 524,288 (512 KiB); v1 is fixed at 223,007 bytes |

The verifier also requires the sealed claim digest to equal the typed SHA-256
digest of the exact successful `Halted(0)` claim
`ReceiptClaim::ok(image_id, SHA-256(canonical_statement))`. The sealed output
control root must equal the pinned control root, and the code control ID must
be a leaf of the pinned allowed-control tree. No development/fake receipt,
composite receipt, Groth16 receipt, or alternate hash suite is accepted.

Any change to the hash, circuit, control root, control IDs, proof system,
trace height, seal layout, format version or profile ID is a hard fork and
requires a new manifest.

## 2. Field, permutation, sponge and transcript

| Property | Normative value | Source |
|---|---|---|
| Base field | BabyBear, `p = 15·2^27 + 1 = 2,013,265,921`, 2-adicity 27, ~30.9069 bits | `CORE field/baby_bear.rs:15-19,84` |
| Word representation | `Elem(u32)` in Montgomery form; valid canonical values `< p` | `CORE field/baby_bear.rs:64-69,158-169,200-222` |
| Extension field for challenges | Degree 4 over BabyBear, `F_p[X]/(X^4 + 11)`, ~123.6 bits | `CORE field/baby_bear.rs:374-379` |
| Poseidon2 width `t` | 24 cells | `ZKP core/hash/poseidon2/consts.rs:23-28` |
| Rate / capacity / output | 16 / 8 / 8 cells | `ZKP core/hash/poseidon2/mod.rs:38-42` |
| S-box | `x^7`; implemented via `x2, x4, x6, x7`; no inverse S-box used | `ZKP core/hash/poseidon2/mod.rs:121-136` |
| Full rounds | 8 = 4 initial + 4 final | `ZKP core/hash/poseidon2/consts.rs:30-34` |
| Partial rounds | 21, S-box on cell 0 only | `ZKP core/hash/poseidon2/consts.rs:36-40`, `mod.rs:134-136,195-199` |
| Total rounds / constants | 29 rounds; 696 in-tree round constants (29×24 entries) | `ZKP core/hash/poseidon2/consts.rs:51-139` |
| External matrix | `M_EXT = (I_6 + J_6) ⊗ M4`; the dense `_M_EXT` literal is unused | `ZKP .../mod.rs:146-182`, `consts.rs:141-167` |
| Internal matrix | `M_INT = J_24 + diag(M_INT_DIAG_HZN)` | `ZKP .../mod.rs:138-144`, `consts.rs:169-184` |
| Digest | 8 BabyBear elements; stored in a `Digest` of 8 `u32` words | `ZKP core/digest.rs:15-45,62`; `ZKP .../mod.rs:103-109` |

The external matrix applies the four-row circulant `M4` (rows
`[5,7,1,3]`, `[4,6,1,1]`, `[1,3,5,7]`, `[1,1,4,6]`) to each of six 4-cell
blocks and adds the sum of all six outputs to every block. The internal matrix
implementation computes `sum = Σ cells[i]`, then
`cells[i] = sum + M_INT_DIAG_HZN[i]·cells[i]`; the 24 diagonal constants and
the first/last round-constant rows are recorded in the Phase 1 supporting
audit `research/optionB.md §3`. The constants follow the HorizenLabs BabyBear
width-24 provenance; no reproducible in-tree seed/generator for this constant
file was found (audit documentation gap).

Sponge (`ZKP core/hash/poseidon2/mod.rs:227-254`):

1. Start with 24 zero cells.
2. Write each input element to the next rate cell; after 16 elements permute
   and reset the rate cursor.
3. After the loop, if the cursor is non-zero **or the input was empty**,
   zero-fill the remaining rate cells and permute once.
4. Output the first 8 cells; the last 8 cells are the capacity.

The sponge is unpadded with respect to length: there is no length prefix, no
padding byte and no typed domain-separation tag. An exact 16-multiple input is
not given an extra permutation; empty input still permutes the zero state.
The source explicitly notes that unpadded collision resistance is only for
fixed-size inputs and warns about length extension for variable sizes.
`hash_pair(a,b)` is this function on the 16 Montgomery-decoded words of
`a || b`, then re-encoded as Montgomery words. The only domain separation in
the STARK transcript is call-site/order and input length.

`hash_elem_slice` and `hash_ext_elem_slice` hash internal BabyBear element
representations; `is_digest_valid` rejects any word `>= p`, and Merkle
verification checks top-row digests and siblings are valid
(`ZKP core/hash/poseidon2/mod.rs:47-78`, `ZKP verify/merkle.rs:104-107,170-173`).

The Fiat–Shamir generator is `Poseidon2Rng` (`ZKP core/hash/poseidon2/rng.rs:27-88`):
a 24-cell state, all-zero initially; `mix(digest)` adds the 8 digest words into
cells `0..8` as Montgomery words and permutes; squeezing returns the first 16
cells, then permutes. `random_ext_elem` consumes four base elements;
`random_bits` consumes four base elements and masks low bits, using the first
nonzero. Transcript commitments use `commit(digest) -> rng.mix(digest)` and
challenges squeeze from the same state (`ZKP verify/read_iop.rs:79-108`).

## 3. Poseidon2 object register (24 objects)

Layer keys: **R** = outer recursion STARK (the final succinct seal); **V** =
rv32im segment STARK (verified inside the recursion program; its seal is not
carried in the final succinct receipt); **M** = receipt/claim metadata or
commitments; **O** = other default-stack object.

| # | Object (layer) | Role | Hash / construction | Field / width | Security-relevant | Source |
|---:|---|---|---|---|---|---|
| 1 | `Digest` container (all) | Fixed digest slot | Poseidon2 fills 8 BabyBear words; SHA-256 fills 8 words / 32 bytes | 8×u32 = 256 storage bits | Type-level | `ZKP core/digest.rs:30-45,62` |
| 2 | Poseidon2 digest / `hash_pair` / `hash_elem_slice` (all STARK) | Merkle and transcript hash primitive | Poseidon2 sponge, t=24, rate=16, capacity=8, output=8 | ≤`p^8` ≈ 247.255 bits | **yes** | `ZKP core/hash/poseidon2/mod.rs:38-69,103-109,227-254` |
| 3 | `Poseidon2Rng` state and squeezed values (R/V) | Fiat–Shamir transcript challenges | Sponge RNG: mix 8 words, squeeze 16 cells; ext challenge = 4 base elements | 24 cells; ext ~123.6 bits | **yes** (PCS/FRI FS) | `ZKP core/hash/poseidon2/rng.rs:50-88`; `verify/read_iop.rs:79-108` |
| 4 | `PROOF_SYSTEM_INFO` and `CIRCUIT_INFO` hashes (R/V) | Transcript domain/version binding | `hash_elem_slice` of encoded protocol strings | 8 BabyBear | yes | `ZKP verify/mod.rs:185-194`; `adapter.rs:92-120`; `REC info.rs:21-24` |
| 5 | V output globals (`state_in`, `state_out`, `input`, `output`, …) | Committed STARK public output | `hash_elem_slice` over 32+1 read elements incl. `po2` | 8 BabyBear roots; globals 16-bit chunks | yes | `ZKP verify/mod.rs:449-475,518`; `RV lib.rs:122-175` |
| 6 | V trace Merkle roots/nodes (code, data, accum groups) | STARK trace commitments | Leaves = `hash_elem_slice(column)`; nodes = `hash_pair` | 8 BabyBear | **yes** | `ZKP verify/mod.rs:199-222`; `verify/merkle.rs:84-193`; `prove/merkle.rs:54-92`; `hal/cpu.rs:555-579` |
| 7 | V FRI round roots/final coefficient hash | FRI/PCS commitments | `hash_pair` for nodes; `hash_elem_slice` for final coefficients | 8 BabyBear | **yes** | `ZKP prove/fri.rs:39-126`; `verify/fri.rs:40-58,130-147` |
| 8 | Guest-memory page digests (V; `2^22` pages) | Leaves of memory Merkle tree | 32 successive raw `poseidon2_mix` calls; 8 words = 16 halfwords per block; capacity chained; output first 8 cells via `as_u32()` (canonical) | 8 canonical BabyBear words | **yes** | `BINFMT image.rs:363-379`; `RV execute/pager.rs:41-42`; `execute/poseidon2.rs:108-145` |
| 9 | Guest-memory internal nodes (depth 22) | Binds initial/post memory state | One raw permutation on `[rhs(8), lhs(8), 0(8)]`; output first 8 cells via `as_u32()` (canonical); rhs before lhs | 8 canonical BabyBear words | **yes** | `BINFMT image.rs:61-80,462-490`; `RV execute/platform.rs:20-25`; `prove/witgen/poseidon2.rs:64-90` |
| 10 | `SystemState.merkle_root` in pre/post state (V→M) | Memory image/post-state root inside claim | Poseidon2 memory root row 9 wrapped by SHA-256 `SystemState` | inner 8 canonical BabyBear; outer SHA-256 | **yes** (nested) | `BINFMT sys_state.rs:29-55,69-73`; `ZKVM claim/receipt.rs:173-185`; `ZKVM host/server/exec/executor.rs:302-309` |
| 11 | ImageID (M/O) | Program identity | SHA-256 tagged `SystemState{pc:0, merkle_root}`; inner merkle root is row 9 | outer SHA-256; inner 8 BabyBear | mixed; inner collision breaks binding | `BINFMT elf.rs:394-396`; `sys_state.rs:69-73` |
| 12 | Recursion control ID (R) | Identifies the executed ZKR | FRI Merkle root of the code-group columns after interpolation/shift/LDE | 8 BabyBear | **yes** | `REC prove/program.rs:71-103`; `prove/mod.rs:52-55`; `ZKVM receipt/succinct.rs:145-176` |
| 13 | `control_inclusion_proof` (R/M) | Binds control ID into allowed root | Fixed-depth-8 path: 8 sibling digests + leaf index | 8×8 BabyBear; index u32 | **yes** | `ZKVM receipt/merkle.rs:26-30,49-57,98-134,137-173`; `receipt/succinct.rs:159-170` |
| 14 | `control_root` / `ALLOWED_CONTROL_ROOT` (M) | Root of allowed ZKR set | Poseidon2 depth-8 Merkle root over 256 leaves (27 populated, 229 zero) | 8 BabyBear | **yes** | `REC control_id.rs:53-55`; `ZKVM receipt/succinct.rs:316-330,387-398` |
| 15 | Recursion output slot 0 = `inner_control_root` (R/M) | Control root used by inner receipts | Output words at even indices of first 16-word slot; 8 words + padding | 8 BabyBear | **yes** | `ZKVM receipt/succinct.rs:185-206`; `ZKVM host/recursion/prove/mod.rs:618-649,686-710` |
| 16 | Recursion output slot 1 = claim digest (R/M) | Authenticates the claim | SHA-256 encoded as 16 halfwords, read by `read_sha_halfs` | 16×16 bits = 256 bits | yes, but **SHA-256, not Poseidon2** | `ZKVM receipt/succinct.rs:207-217`; `BINFMT sys_state.rs:76-112` |
| 17 | R trace group Merkle roots/nodes (code, data, accum, check) | Outer recursion STARK trace commitments | Same suite: `hash_elem_slice` leaves, `hash_pair` nodes | 8 BabyBear | **yes** | `ZKP verify/mod.rs:199-222,299-308`; `ZKVM receipt/succinct.rs:145-176` |
| 18 | R FRI round roots/final coeff hash/`coeff_u` | Outer FRI/PCS commitments | Same as row 7 plus `hash_ext_elem_slice` for `coeff_u` | 8 BabyBear | **yes** | `ZKP verify/mod.rs:325-331`; `verify/fri.rs:40-58,130-147` |
| 19 | R transcript challenges (`poly_mix`, DEEP `z`, FRI mixes, query bits, accum mix) | Fiat–Shamir for outer proof | `Poseidon2Rng`; base or extension elements, query bits masked | base ~30.9 bits; ext ~123.6 bits | **yes** | `ZKP verify/mod.rs:296,317,387,535`; `verify/fri.rs:56,140-141` |
| 20 | Recursion VM Poseidon2 units (R) | In-circuit hashing used by ZKRs (control roots, inclusion paths, claim inputs) | `poseidon2_mix` state-machine preflight, same permutation | state width 24 | yes (integrity of computation) | `REC prove/preflight.rs:189-196,301-324`; `REC prove/preflight.rs:24` |
| 21 | Guest Poseidon2 ecall (optional V primitive) | User-invoked accelerator; unused unless guest calls it | Same permutation, flags `PFLAG_IS_ELEM`, `PFLAG_CHECK_OUT`, low-16 count; capacity via `state_addr`; 8-word output | 8 canonical BabyBear words | yes if invoked | `PLATFORM syscall.rs:468-491`; `RV execute/poseidon2.rs:56-181,282-293` |
| 22 | Assumption `control_root` (O) | Control root inside an assumption | Poseidon2 digest nested inside SHA-256 `risc0.Assumption` | 8 BabyBear inside SHA-256 | yes | `ZKVM claim/receipt.rs:462-486` |
| 23 | `verifier_parameters` fingerprint (M) | Version/parameter selector | SHA-256 tagged struct over `control_root`, `inner_control_root`, SHA-256(proof-system info), SHA-256(circuit info) | 32 bytes | yes, **SHA-256, not Poseidon2** | `ZKVM receipt/succinct.rs:371-398,411-417` |
| 24 | `ReceiptClaim` / `Output` / assumptions list / journal digests (M/O) | Public statement and journal binding | SHA-256 tagged structs and SHA-256 bytes; may embed Poseidon2 memory/control roots from rows 10/22 | 32 bytes each | **not Poseidon2** except embedded roots | `ZKVM claim/receipt.rs:326-340,441-449,530-537`; `BINFMT hash.rs:69-88` |

Rows 8–9 are a second Poseidon2 family: node hashing is a single raw
permutation with `rhs || lhs` order and canonical (`as_u32`) words, unlike the
STARK `hash_pair` Montgomery/`a || b` sponge. Page hashing chains capacity
over 32 halfword blocks. `BINFMT image.rs:502-528` records the zero-page and
zero-subtree cache. The memory root is wrapped by SHA-256 `SystemState` before
entering the receipt claim; a Poseidon2 collision in the memory tree would
break ImageID/claim binding assuming SHA-256 remains intact.

The optional guest Poseidon2 ecall and keccak accelerator are not invoked by
default. Groth16 / BN254 Poseidon (including legacy `poseidon_254`) is outside
this succinct profile and forbidden on the node path.

## 4. SHA-256 boundary (do not count these as Poseidon2)

- **Journal digest:** SHA-256 over the exact raw journal bytes
  (`ZKVM guest/env/mod.rs:143-174`; rechecked host-side in
  `ZKVM receipt.rs:185-199,228-259`).
- **Claim digest:** SHA-256 `tagged_struct("risc0.ReceiptClaim", [input,
  pre, post, output], [sys_exit,user_exit])`
  (`ZKVM claim/receipt.rs:326-340`); `Output` uses SHA-256 tagged struct over
  journal and assumptions digests (`:441-449`); assumptions use SHA-256
  `tagged_list` (`:530-537`, `BINFMT hash.rs:94-110`).
- **Verifier parameters fingerprint:** SHA-256 tagged struct
  `risc0.SuccinctReceiptVerifierParameters`; default digest
  `d6f799…d5c2` (`ZKVM receipt/succinct.rs:371-398,411-417`). It is a digest
  of a structure containing Poseidon2 roots, not a Poseidon2 output.
- **ImageID:** SHA-256 `SystemState` wrapper over the Poseidon2 memory root
  (row 11).
- **Receipt metadata:** not cryptographically bound and **dropped** from the
  canonical Gram proof; it never selects parameters.

SHA-256/BLAKE2b hash-suite registry entries and the `SHA256_CONTROL_IDS` table
exist in v3.2.0, but no supported end-to-end prover uses them for this profile.

## 5. Reproducible allowed-control-root derivation

Inputs and constants:

- `ALLOWED_CODE_MERKLE_DEPTH = 8` (`ZKVM receipt/merkle.rs:26-30`), complete
  tree over 256 leaves; omitted leaves are `Digest::ZERO`.
- `MIN_LIFT_PO2 = 14` (`REC control_id.rs:18-19`), `MAX_CYCLES_PO2 = 24`
  (`ZKP lib.rs:37-38`), `DEFAULT_MAX_PO2 = 22` (`ZKVM receipt.rs:895-899`),
  `RECURSION_PO2 = 18` (`ZKVM receipt/succinct.rs:50-51`).
- Allowed leaf names are gathered in a `BTreeSet` (`ZKVM receipt/succinct.rs:275-314`):
  the 9 base ZKRs
  `identity.zkr`, `join.zkr`, `join_povw.zkr`, `join_unwrap_povw.zkr`,
  `resolve.zkr`, `resolve_povw.zkr`, `resolve_unwrap_povw.zkr`,
  `union.zkr`, `unwrap_povw.zkr`,
  plus `lift_rv32im_v2_{14..22}.zkr` and
  `lift_rv32im_v2_povw_{14..22}.zkr`.
- Each name maps to its digest in `POSEIDON2_CONTROL_IDS`
  (`REC control_id.rs:61-191`); `ALLOWED_CONTROL_IDS` at `:23-51` is the
  resulting 27-element source-order list, which is also the ASCII-sorted name
  order. The remaining `256 - 27 = 229` leaves are zero.
- The source-tested root constant is `ALLOWED_CONTROL_ROOT` at
  `REC control_id.rs:53-55`:
  **`361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775`**.

Exact tree hash (using the default Poseidon2 suite):

```text
H(a,b) = Poseidon2HashFn::hash_pair(a,b)
       = unpadded_hash(decode_Montgomery(a) || decode_Montgomery(b))
         output re-encoded as 8 Montgomery words

level[0][0..27]  = POSEIDON2_CONTROL_IDS[name] for names in sorted order
level[0][27..256] = 0^8
for d in 0..8:
    for i in 0..(256 >> (d+1)):
        level[d+1][i] = H(level[d][2*i], level[d][2*i+1])
root = level[8][0]
assert root == ALLOWED_CONTROL_ROOT
```

The depth-8 tree uses `hash_pair` at every internal node; missing leaves are
`Digest::ZERO`, not a nonzero zero-page digest. Inclusion verification
requires exactly 8 sibling digests and rejects indices with bits outside the
fixed-depth path (`ZKVM receipt/merkle.rs:137-173`; Gram canonical profile
additionally requires `index < 256`).

**Independent reproduction performed for the Phase 1 audit:** a throwaway
Python model parsed the pinned `ROUND_CONSTANTS` and `M_INT_DIAG_HZN`, implemented
BabyBear arithmetic and the exact permutation, reproduced the 24-cell
permutation vector (`ZKP core/hash/poseidon2/mod.rs:339-359`), the 32-element
`hash_elem_slice` vector (`:362-386`), and computed the 27-leaf/229-zero-leaf
root above from `POSEIDON2_CONTROL_IDS`. All three checks passed. This validates
the description/encoding, not cryptographic security.

Control-root/ID generation provenance: upstream `xtask` bootstrap computes
each ZKR control ID (code-group Merkle root after interpolation/shift/LDE),
builds the `MerkleGroup`, writes the constant (`xtask/src/bootstrap.rs:74-155`),
and the v3.2.0 test asserts runtime
`allowed_control_root("poseidon2", DEFAULT_MAX_PO2)` equals it
(`ZKVM receipt/succinct.rs:419-425`). `po2_max = 24` adds four lift entries and
computes a different root; it is not the default profile.

## 6. Security accounting

`Digest` has 8×32 = **256 storage bits**, but a valid Poseidon2 digest has
eight BabyBear elements in `[0,p)`:

```text
log2(p)                  = 30.9068905963...
8 * log2(p)              = 247.25512477... bits
classical birthday       = 2^(247.2551/2) = 2^123.6276
BHT generic quantum      = 2^(247.2551/3) = 2^82.4184
using rounded 248 bits   = 2^(248/3)      = 2^82.6667
```

| Attack model | Formula | Exact candidate space | Rounded 248 bits | SHA-256 comparison |
|---|---|---:|---:|---:|
| Classical birthday | `N^(1/2)` | **~2^123.63** | ~2^124 | ~2^128 |
| BHT quantum collision search | `N^(1/3)` | **~2^82.42** | ~2^82.67 | ~2^85.33 |

The candidate space and sponge capacity both have ~247.255 bits; 256 bits is
only the storage width because `[p,2^32)` word patterns are invalid. The gap
from ideal 256-bit SHA-256-style collision security is ~2.9 bits quantum
(`2^82.42` vs `2^85.33`).

**These are generic ceilings, not proofs of forgery cost or algebraic
security.** They assume an ideal random function and, for BHT, large
quantumly addressable memory. Multi-target/many-Merkle-node effects can only
lower the ceiling and have not been quantified here. The actual width-24
instance's resistance to interpolation/Gröbner/CICO/collision attacks is an
open independent-cryptanalysis question. The ~97-bit FRI/proximity vendor
target is a separate, conjectural budget and is not added to or substituted
for collision security.

**Tier-M conclusion:** 247.255 collision-relevant bits is far below the
required ≥384-bit state per security-critical commitment/transcript. Even a
256-bit hash would not meet it; an application SHA-512 hash does not change
this proof transcript. Tier-M remains an unresolved mainnet blocker.

Open obligations before any Tier-M claim or production use:

1. Independent algebraic cryptanalysis of this exact field/width/S-box/round
   count/constant set; generic bounds are not a substitute.
2. Multi-target and many-commitment analysis across all trace/FRI/control/
   memory trees and 50 FRI queries.
3. Analysis of the unpadded, untagged rate-overwrite sponge and RNG low-bit
   extraction in the full Fiat–Shamir protocol; QROM FS security is unproved.
4. Published HVZK/ZK simulator and audit of recursion noise (1,024 random rows),
   lookup/permutation terminals and witness distribution; upstream states
   there is no mathematical ZK proof.
5. Message-bound proof-of-knowledge/extraction, non-malleability and
   simulation-extractability as applicable; receipt metadata can never be
   security-relevant.
6. Reproducible provenance for the Poseidon2 round constants and independent
   audit of the memory-tree/page-digest construction.
7. Formal PCS/proximity soundness for the exact parameters and complete
   implementation/constant-time audit.

## 7. Measured size and block-budget headroom

Measured public RISC Zero **v3.2.0** `Succinct` vectors from
`zkVerify/risc0-verifier` commit
`b751a861093986e9b437f4b7487cc868b24084a0` (Apache-2.0; both use the same
image ID and the pinned default parameters):

- seal: 55,667 u32 words = **222,668 bytes** (exact, measured);
- equivalent upstream bincode receipt: **223,242 bytes** (8-byte journal);
- on-disk upstream CBOR fixture: 278,927 bytes and 278,925 bytes;
- Gram canonical v1 proof (the actual consensus wire bytes): **223,007 bytes**
  for each fixture.

These are RISC Zero test-guest receipts, not a Gram guest proof measurement.
The Gram proof size is expected to differ only in the small claim/journal
framing already accounted for by the canonical fixed proof size; a native
Gram-guest proof measurement is still required before freezing timing/size
benchmarks.

Block-budget arithmetic using the Stage 0 non-proof transaction overhead of
4,109 bytes:

```text
using measured upstream receipt 223,242 B:
  8 * (223,242 + 4,109) = 1,818,808 bytes = 1.735 MiB (1.819 MB decimal)
  headroom under 8 MiB = 8,388,608 - 1,818,808 = 6,569,800 bytes

using canonical proof 223,007 B:
  8 * (223,007 + 4,109) = 1,816,928 bytes = 1.733 MiB (1.817 MB decimal)
  headroom under 8 MiB = 8,388,608 - 1,816,928 = 6,571,680 bytes
```

Thus eight full shielded transactions cost about **1.82 MB decimal (1.73 MiB,
not 1.82 MiB)** including proof and non-proof overhead, leaving over 6.2 MiB
of the 8 MiB block cap for headers/other protocol framing. This is comfortably
inside the 8 MiB cap and eliminates the prior eight-1-MiB-proofs budget
conflict for this Tier-T profile. Block-byte precedence and the eight-transaction
count cap still apply; all figures must be re-measured for the real Gram
guest and before any block-budget freeze.

## 8. Evidence, provenance and change control

- Normative Stage 0: [[docs/GRAM_STAGE_0_REV3|Stage 0 Revision 3]].
- Decision/addendum: [[docs/GRAM_STAGE_0_REV3_1_ADDENDUM|Stage 0 Revision 3.1 Addendum]].
- Full supporting source audit and web references: `research/optionB.md`.
- Upstream pin: `v3.2.0` / `31f6d18c3aac6032f2d1730f9886af3c2724ad6d`;
  public vectors/license/provenance:
  `gram-zk-verifier/tests/fixtures/README.md`.
- Canonical layout implementation: `gram-zk-verifier/src/canonical.rs`;
  verification boundary: `gram-zk-verifier::verify_canonical`.
- No SHA-256 composite profile is accepted. Its rejection, including the
  measured >1 MiB five-segment projection and missing recursion masking, is
  recorded in `research/optionA.md` and the addendum.

This manifest is bound to the pinned RISC Zero release, profile ID `1`, format
version `1`, the listed control root and verifier parameters. Replacing any
backend/hash/profile constant requires a new manifest and is a hard fork.
This is a **Tier-T research** manifest; do not cite it as Tier-M admission.
