# Gram `pool_v1` — consumer-speed Plonky3 hiding STARK

## 1. Scope and frozen baseline

This is the Phase V1-1 circuit specification for `pool_v1`. It does not alter `gram-pow`, `gram-storage`, `gram-wallet`, `gram-mempool`, `pool_v0`, `gram-zk-verifier`, `relation/`, or `methods/guest/`. The archived v0 baseline is annotated tag `pool-v0-archive` on commit `d2315318d33035504e60a740798a8e3e6dce5f25`; work proceeds on `pool-v1`. All hashes and public encodings below are normative and versioned independently of `pool_v0`.

The circuit proves knowledge of a valid fixed-arity 2-input/2-output shielded spend. Honest proving and verification are real Plonky3 proofs; the only mock in tests may be an in-memory witness-oracle convenience, never the proof verifier. The proof system must be zero-knowledge and hiding for witness values; public inputs and transaction sizes are not hidden.

## 2. Field, extension and frozen primitives

- Base field: **KoalaBear**, `p = 2^31 - 2^24 + 1 = 0x7f000001`, via `p3-koala-bear = "=0.8.0"`. Every serialized base-field value is a 4-byte `u32` little-endian and MUST be strictly `< p`.
- Challenge field: quartic extension **`KoalaBear^4`** (`BinomialExtensionField<KoalaBear, 4>`), challenge dimension 4. This is the Plonky3 FRI challenge field and provides the ~124-bit extension-field batching/challenge space. It is not a second execution field.
- Poseidon1: the exact `default_koalabear_poseidon1_24` parameters, width 24, round constants `KOALABEAR_POSEIDON1_RC_24`, cubic S-box `x^3`, provided by `p3-poseidon1 = "=0.8.0"`. All permutations in trace and reference evaluator use this single primitive. No custom round constants, optimized S-box variant or reduced-round variant is permitted in V1.
- Digest: **12 base-field elements**, each `< p`; canonical encoding is 12 `u32` little-endian words = 48 bytes. `12*31 = 372` bits. Poseidon1 collision security is the ~124-bit BHT quantum-collision target (`2^(372/3)`), not 128-bit. The outer PCS uses SHA-512 independently and does not reduce the algebraic-hash assumption to Poseidon1.

### 2.1 Domain-separated Poseidon1 sponge

Rate = 12, capacity = 12. Numeric domain codes are placed in the capacity at state indices 12 and 13 at initialization; all remaining capacity entries and all rate entries start at zero. No domain code is an input-rate element.

```text
state[0..24] = 0
state[12] = D                         (u32 < p)
state[13] = input_element_count       (u32 < p)
state[14..24] = 0
chunks = ceil(input_count / 12), at least one (possibly zero-padded) chunk
for each chunk c of up to 12 input elements:
    state[0..12] += c (zero pad missing elements), field addition mod p
    state = Poseidon1-24_permute(state)
return state[0..12]                   (12-element digest)
```

Every input is represented as a sequence of canonical base-field elements. Integers wider than one field element are encoded as four little-endian **16-bit limbs** (`u64 = sum limb[k]*2^(16k)`), with every limb range-checked by a sixteen-bit Boolean decomposition in circuit.

Domain codes:

| Hash | Capacity tag `D` | Input element sequence |
|---|---|---|
| `H_POOL` | `0x1001` | byte-pack of 64-byte chain `g` concatenated with field element `1` (pool version) |
| `H_ADDR` | `0x1002` | `g_pool1[12] || sk[4]` |
| `H_NOTE` | `0x1003` | `g_pool1[12] || v[4] || pk[12] || rho[4] || rcm[4]` |
| `H_NF` | `0x1004` | `g_pool1[12] || sk[4] || rho[4]` |
| `H_LEAF` | `0x1005` | `g_pool1[12] || cm[12]` |
| `H_NODE` | `0x1006` | `g_pool1[12] || level(u32) || left[12] || right[12]` |
| `H_CT` | `0x1007` | `g_pool1[12] || pack(ct0) || pack(ct1)` |

`pack(bytes)` encodes consecutive 3-byte groups little-endian as `b0 + 256*b1 + 65536*b2`; a final group of one or two bytes has the absent higher bytes zero. It is injective on fixed-length byte strings 1,852 and 3,704 here. `g_pool1 = H_POOL(g_chain[64] || 1)` is the public pool identifier. `ct_binding_digest = H_CT(g_pool1,ct0,ct1)`; each 1,852-byte ciphertext packs to 618 elements and the full input is exactly 12+618+618=1,248 elements (104 absorb blocks). No truncated ciphertext, hash-only shortcut or unconstrained claim is allowed.

`pk_i = H_ADDR(g_pool1,sk_i)` is the spend public key, with `sk_i` four canonical secret field elements (124-bit nominal secret space). `rho_i` and `rcm_i` are each four canonical elements supplied as witness. `H_NOTE(g,v,pk,rho,rcm)` is the 12-element note commitment. `H_NF(g,sk,rho)` is the 12-element nullifier and is **always** computed, including dummy inputs.

### 2.2 Depth-32 Merkle tree

Leaves are note commitments. For a fixed `g_pool1`:

```text
leaf_digest(cm)  = H_LEAF(g_pool1, cm)
empty_leaf       = H_LEAF(g_pool1, 0^12)
node(level,L,R)  = H_NODE(g_pool1, level, L, R), level in 0..31
empty_node[0]    = empty_leaf
empty_node[l+1]  = node(l, empty_node[l], empty_node[l])
```

For path bits `pos_bits[0..32]` (bit 0 = least-significant direction at the bottom), `cur=leaf_digest(cm_in)`; at level `l`, left is `cur` when bit `l` is zero and the supplied sibling otherwise, right is the other element; `cur=node(l,left,right)`. After 32 levels the real non-dummy root MUST equal `anchor_root`. Each bit is constrained to `{0,1}`. Sparse unused leaves use the defined empty nodes. The anchor is a canonical post-block root from the applicable parent window; storage/replay policy is outside this circuit but the proof binds the chosen root.

## 3. Public inputs: canonical `StatementV1`

Canonical bytes are **345 bytes**:

```text
version:u8 = 1
g_pool1[12]                        48 bytes
anchor_root[12]                    48
nf_0[12], nf_1[12]                 96
cm_out_0[12], cm_out_1[12]         96
fee:u64 LE                          8
ct_binding_digest[12]              48
```

Every 12-element digest is serialized as its canonical 12×u32 little-endian encoding. The verifier enforces version 1, canonical words `< p` (including fee encoding independent), exact length and these statement invariants: `nf_0 != nf_1`, `cm_out_0 != cm_out_1`, and `1 <= fee <= 2^32-1`.

The AIR public-value vector is exactly **88 field elements** in this order:

```text
g_pool1[12], anchor_root[12], nf_0[12], nf_1[12],
cm_out_0[12], cm_out_1[12], ct_binding_digest[12],
fee_limb[0..4]  (four 16-bit little-endian limbs)
```

The proof transcript MUST absorb a full protocol domain `"gram/pool-v1/statement"` plus the exact 345 canonical bytes before any trace/proof commitment or challenge is sampled. Thus two different statements, fields or fee limbs cannot share a proof transcript. The verifier recomputes the same transcript from caller-provided `StatementV1`; it never accepts a prover-supplied statement.

## 4. Witness and exact relation

Witness (all values canonical field elements unless stated): for `i=0,1`, `sk_i[4]`, `rho_in_i[4]`, `rcm_in_i[4]`, `pk_in_i[12]`, `v_in_i[4]` limbs, `is_dummy_i`, `pos_bits_i[32]` bits, `siblings_i[32][12]`; for `j=0,1`, `pk_out_j[12]`, `rho_out_j[4]`, `rcm_out_j[4]`, `v_out_j[4]` limbs; `fee` four 16-bit limbs (two high limbs MUST be zero), ciphertext bytes `ct0,ct1[1852]`, and any auxiliary Boolean/carry/inverse witnesses. `rho`/`rcm` are distinct four-element values when producing a new note; the proof only fixes the openings and their hashes.

For each input `i`:

1. `is_dummy_i in {0,1}` via `is_dummy_i*(1-is_dummy_i)=0`.
2. `pk_in_i == H_ADDR(g_pool1,sk_i)` and `cm_in_i == H_NOTE(g_pool1,v_in_i,pk_in_i,rho_in_i,rcm_in_i)`. `cm_in_i` is the supplied opening commitment (not separately public, but its Merkle path ends at public `anchor_root`).
3. `nf_i == H_NF(g_pool1,sk_i,rho_in_i)` **unconditionally**. Two-input distinctness `nf_0 != nf_1` is enforced as a field inequality (witness inverse of difference), not merely by the host.
4. All 32 position bits and all 32×12 sibling elements are constrained by the path equations of §2.2. `(1-is_dummy_i)*(computed_root_i-anchor_root)=0` and `is_dummy_i*v_in_i[k]=0` for all four limbs. A dummy note therefore has a valid value-zero note opening and nullifier but no membership requirement.
5. Every value limb has exactly sixteen Boolean bits: `v_limb[k] = sum_{b=0}^{15} bit[16k+b]*2^b`; every `bit*(1-bit)=0`. `v` is the corresponding u64; no modular-field interpretation of values is allowed.

For each output `j`: `cm_out_j == H_NOTE(g_pool1,v_out_j,pk_out_j,rho_out_j,rcm_out_j)` with the same limb Boolean decomposition. `cm_out_0 != cm_out_1` is enforced by a witness inverse. `pk_out` is any canonical 12-element key digest; output ownership is not revealed.

**Fee and conservation.** Fee limbs are four 16-bit little-endian limbs; limbs 2 and 3 MUST be zero and fee MUST be in `[1,2^32-1]` (nonzero is enforced with a witness inverse of the fee field value). Let each value's four limbs be `u16` range-checked. Define binary-carry addition chains, with every carry a Boolean witness and carry-in at limb 0 zero:

```text
sumIn = add4(v_in_0, v_in_1)          // carry_0=0, carry_{k+1} in {0,1}, final carry_4=0
tmp   = add4(v_out_0, v_out_1)         // same
sumOut= add4(tmp, fee)                 // same, final carry_4=0
for k=0..3: sumIn_limb[k] == sumOut_limb[k]
```

Each addition row satisfies `a[k]+b[k]+carry_k == result[k]+65536*carry_{k+1}` over integers/field values; because all limbs are range-checked and all carries Boolean with top carry zero, this is exact unsigned u64 addition without mod-p wrap. This enforces exact `v_in_0+v_in_1 = v_out_0+v_out_1+fee`, including dummies' zero inputs. Any witness with non-conserving values, a value >=2^64, a non-boolean bit/carry, or fee outside range is not a satisfying trace and must not yield a valid proof.

**Ciphertext binding.** `ct_binding_digest == H_CT(g_pool1,ct0,ct1)` with both full 1,852-byte ciphertexts supplied as witness bytes. There is no alternative unconstrained digest gadget. The circuit does not judge Normal versus TurnstileExit policy; it binds all bytes so a caller checking kind/magic cannot have them changed without changing the public digest and proof. The helper exposes canonical `ct_binding_digest` and statement construction; TurnstileExit uses exactly the `gram-pow` magic/opening digest/zero-tail layout (including zero `ct1`).

All constraints above are enforced by the AIR, not merely by `relation_v1`. The native evaluator `relation_v1.rs` is a separate differential oracle over the same relation and must return the same accept/reject result for every test mutation.

## 5. AIR and PCS construction

The crate implements one auditable AIR over KoalaBear with a fixed trace height (a power of two at least 2^14, actual row/column counts printed by the benchmark) and fixed arity. It may decompose hashing into permutation/round rows, value/Boolean rows, sponge wiring rows and a final boundary row; all hash permutations must be constrained by the AIR or an equally sound committed lookup with the exact Poseidon1 parameters. No hash is a free witness copy. Public boundary constraints bind all 88 public field elements. The AIR degree, preprocessed width if any, trace width and row count are frozen constants in the crate and reported in the Phase V1-1 report.

### 5.1 PCS, FRI and security target

- `HidingFriPcs`, with **both** the trace/quotient MMCS and the FRI folding MMCS set to hiding Merkle-tree MMCS (`MerkleTreeHidingMmcs`), using the supplied cryptographic RNG. This pairing is not compile-time enforced upstream, so the constructor MUST assert the actual hiding types/config at runtime and tests must use the same hiding PCS and verifier as production.
- Exact `FriParameters`: `log_blowup=3`, `log_final_poly_len=0`, `max_log_arity=1` (binary folding), `num_queries=40`, `batch_proof_of_work_bits=20`, `commit_proof_of_work_bits=20`, `query_proof_of_work_bits=20`. The FRI MMCS uses SHA-512 and the same parameters.
- `HidingFriPcs::num_random_codewords=4` (at least the quartic extension dimension). Each proof uses fresh OS CSPRNG randomness; masks/RNG state must never be copyable/reused. `HidingFriPcs` must enforce its budget `trace_height >= 2*(num_queries + 4*opening_points)`. Fixed trace height is chosen so this holds for the fixed opening-point count; `num_queries=40` and `log_blowup=3` are not user-overridable through production APIs. The disclosure budget is the exact upstream HidingFriPcs budget: at most 40 queried positions and the fixed small number of opening points are revealed, masked by an entire length-N random codeword per column; no raw witness row is disclosed. `p3-security` is invoked to produce the full conjectured and proven-regime breakdown and the implementation MUST reject configuration if conjectured total is below 100 bits. Claim only the reported conjectured/proven figures, not an unconditional proof.
- The verifier uses SHA-512 for all outer Merkle/Fiat-Shamir binding; SHA-512 has 64-byte digests and ~170-bit BHT quantum-collision capacity. Poseidon1's ~124-bit BHT target applies to in-circuit commitments/nullifiers, not to the outer FRI hash assumption.

### 5.2 Canonical proof codec and panic-safe verifier

`ProofV1` has magic bytes **`GRAMV1P\0`** (8), version byte 1, and a canonical, bounded binary grammar. `ProofV1::encode` is deterministic for a proof value; `ProofV1::decode` rejects anything other than exactly one canonical proof object, longer than `MAX_PROOF_V1_BYTES = 524,288` (512 KiB), wrong magic/version, noncanonical `u32 >= p`, any count/width/length not matching the frozen shape, or trailing bytes. The 512 KiB ceiling is chosen so the explicit 64-byte SHA-512 digests, 40 queries and exact hiding parameters remain feasible; truncating SHA-512 or reducing queries to chase a smaller proof is not permitted. Counts are length-prefixed with checked `usize` conversions and bounded **before** allocation; decoding computes required bytes from fixed shape and rejects impossible counts before allocating. Every nested Merkle path is fixed length; every FRI round count, folding arity, query count and opened-row width is exact. Truncations and bit flips anywhere in an encoding are clean errors.

The public verifier is:

```rust
pub fn verify_spend_v1(statement: &StatementV1, proof: &ProofV1) -> Result<(), VerifyError>
```

It checks statement length/version/canonical field words, public value vector exact equality with `StatementV1`, all statement invariants (`nf_0!=nf_1`, `cm_out_0!=cm_out_1`, `1<=fee<=2^32-1`), proof shape and domain-bound challenger absorption before calling Plonky3 verification. Upstream `p3_uni_stark::verify` is **never** called on untrusted decoded wire bytes directly: only after `ProofV1::decode` has validated the exact shape, canonical values and resource bounds. The function catches/converts verifier failures to `Err` and must not panic on malformed proof or statement input. Unit tests cover every region of the proof encoding, huge forged counts, noncanonical field words, truncation and trailing bytes, requiring 0 panics and 0 OOMs. Proof verification executes real Plonky3 verification (no mock path in production).

## 6. Acceptance gates

Real prove/verify tests in `cargo test -p gram-circuit-v1 --release` must cover 2-real, 1-real+1-dummy, 2-dummy with fee>=1 (cannot satisfy conservation at zero, so must fail), and TurnstileExit-bound ciphertext digest. Re-proving the same witness must yield different proof bytes because hiding randomness is live, with both verifying. Every public-input mutation and every hostile witness listed in the Phase V1-1 task must fail either native relation evaluation before proving (`relation_v1`) or produce a trace that the AIR rejects; no hostile proof may verify. Genuine proofs must verify; tampered proofs must not. The benchmark reports exact release-family trace rows/columns, proof bytes, median prove/verify milliseconds over five runs and peak RSS, alongside the p3-security breakdown. Dependency audit must show no RISC Zero, libcrux/ML-DSA, RSA, EC or classical-PK dependency. The crate has `#![forbid(unsafe_code)]`.

All Phase V1-1 work stops after the report, tests/benchmark and read-only red-team export. No `pool_v1` storage/wallet/mempool wiring occurs until this specification and circuit are independently reviewed.
