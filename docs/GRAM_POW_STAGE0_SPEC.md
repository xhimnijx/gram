# Gram Option A — Fair-Launch Permissionless PoW L1

## Stage 0 Architecture Specification

**Status:** Proposed normative specification for executive approval. **Revision:** PoW Stage 0 **rev 2 — `pool_v1` alignment**, 2026-12-26. **Supersedes for consensus architecture:** the PQ-BFT testnet in Stage 0 rev 3/3.1; the shielded-pool, verifier and threat-model material in those documents remains normative wherever this document does not replace it. Rev 1 removed the invalid MTP-coupled consensus future cap, anchored ASERT at Block 1's actual timestamp and introduced the path-compressed radix tree. **Rev 2 replaces the `pool_v0` spend/commitment/nullifier/coinbase/ciphertext mechanics for the active pool with the frozen `gram-circuit-v1` `pool_v1` stack and the public-only P2Pool coinbase; all conflicting older text below is superseded by this Rev 2 amendment.** Rev 1 A1 pinning (KoalaBear modulus `0x7f000001`, even-length MTP upper median, canonical bounded codecs, test-utils opt-in and all red-team fixes) remains in force.

**Archive point:** `bft-v0-complete` is annotated tag `a3fc7bceabd41a2b1eb7bcc2e53a40157abddc9d`, the last fully workspace-tested PQ-BFT commit. Round-2 remediation is preserved separately as unverified commit `cb4ad87` on `phase4-round2-wip` and is **not** part of this specification's baseline. This document is the only change on `pow-stage0-spec`; it does not authorize implementation.

## Revision 2 — `pool_v1` normative amendment

**Frozen circuit dependency:** `gram-circuit-v1` at `152c7dd8f1baf5b6f873ef4d8e089395addc809e` is frozen for V1-2 and must not be modified. Its `StatementV1` is exactly **345 bytes**, its `ProofV1` canonical encoding is at most **524,288 bytes** (512 KiB; raised from the draft 256 KiB because full 64-byte SHA-512 FRI digests at 40 queries need roughly 315–331 KB), and `verify_spend_v1` is the production verifier. The v0 547-byte/223,007-byte formats remain only in archived `pool-v0-archive`; they are not accepted as V1 proofs.

**Pool context and in-circuit hashes.** `g_chain` is the 64-byte PoW chain ID from §3.1. The active pool identifier is `g_pool1 = gram_circuit_v1::hash_pool_v1(g_chain)`, a 48-byte canonical 12-element KoalaBear digest. It replaces `g_pool0` everywhere in the rev 1 text for new blocks. `DigestV1` is 12 canonical u32 words (`< p`, 48 bytes little-endian). Note commitments use the frozen Poseidon1-24 sponge `hash_note_v1` with 4×u16 value limbs, `pk`, four-element `rho` and four-element `rcm`. Leaves are `hash_leaf_v1(g_pool1,cm)`, internal nodes `hash_node_v1(g_pool1,level,left,right)`, with the frozen `empty_leaf`/`empty_node` definitions. Nullifiers are 12-element `hash_nf_v1` digests and the nullifier set is a path-compressed binary radix SMT over the full **384-bit** nullifier. Every V1 hash domain is frozen by `gram-circuit-v1/src/native.rs` (`H_POOL=0x1001`, `H_ADDR=0x1002`, `H_NOTE=0x1003`, `H_NF=0x1004`, `H_LEAF=0x1005`, `H_NODE=0x1006`, `H_CT=0x1007`) and `H_EXIT_V1=0x1008` for the public exit-opening digest; implementations must call the frozen native/AIR definitions rather than reimplementing them.

**Block caps and public-only P2Pool coinbase.** `MAX_REGULAR_TXS` is **16** (not 8), while `MAX_BLOCK_BYTES=8,388,608` remains mandatory; both `txs.len() <= 16` and exact encoded block size `<= 8,388,608` are checked before allocation. `CoinbaseV1` has one `version=1`, `height`, `subsidy`, `fees_total`, then a bounded vector of **1..=128 public-only `CoinbaseOutputV1`** entries, each exactly 88 bytes: `value:u64 LE >= 1`, `pk:DigestV1` 48 bytes, `rho:[u32;4]`, `rcm:[u32;4]`, all canonical. There are no per-output ciphertexts, addresses or commitments on the wire: each commitment is recomputed as the frozen `hash_note_v1` from `(g_pool1,value_limbs,pk,rho,rcm)`. Canonical encoding is 26 header bytes (`version u8 || height u64 || subsidy u64 || fees_total u64 || output_count u8`) plus `88*n` compressed bytecode. Decode rejects wrong version/length/count/trailing/noncanonical words. `validate_coinbase` requires `1<=n<=128`, every value `>=1`, all derived commitments distinct, every sum checked and `sum(values) <= subsidy(height)+block_fees`; it returns the **actual minted sum** `A`. `coinbase_id` uses domain `gram/v1/coinbase-id` over the exact canonical bytes. This is the native P2Pool payout vector (~11.3 KB at 128 miners).

**Under-mint accounting.** Rev 2 permits `A < subsidy+fees`. At each block: `subsidy_issued += subsidy`, `fees_charged += F`, `fees_reminted += F`, `coinbase_value += A`, and the unallocated reward `(subsidy+F-A)` is added to `burned` as provably unclaimed issuance. The invariants remain exactly:

```text
fees_reminted == fees_charged
active_and_immature_pool_value == coinbase_value - fees_charged - exit_claims >= 0
active_and_immature_pool_value + exit_claims + burned == subsidy_issued
```

The immutable coinbase activation queue now stores each slot's bounded vector of **1..=128** `DigestV1` commitments in canonical output order. At the start of `h_current=h_create+100` all commitments in that slot activate in index order; rollback restores the prior vector. The exact `h_create/h_current` wording of §4.4 is unchanged. Dynamic queue/undo storage uses a versioned bounded list per 100-slot bucket.

**`ct_v1` non-malleable view tag inside 1,852 bytes.** Normal outputs use `ct[0]=0x01`; `ct[1]=view_tag=SHA-512("gram/v1/view-tag" || shared_secret[32] || g_pool1_bytes[48])[0]`; `ct[2..1570]` is the 1,568-byte ML-KEM-1024 ciphertext; `ct[1570..1852]` is 282 bytes of AES-256-GCM ciphertext+tag. Its fixed 266-byte plaintext is `value u64 LE || rho[4 u32 LE] || rcm[4 u32 LE] || 226 zero bytes`; AAD is `"gram/v1/note-aead" || g_pool1_bytes[48] || ct[0..1570]` (1,635 bytes). The version byte and view tag are inside the exact ciphertext bytes hashed by frozen `H_CT`, so changing either invalidates `statement.ct_binding_digest` and the proof. `gram-pow` exposes pure byte-layout, view-tag constant-time verification, plaintext/AAD constructors and `classify_tx_kind_v1`; it does not pull a classical-PK or ML-DSA crate into storage. KEM/AES operations remain in `gram-crypto`/later wallet work.

**TurnstileExit v1 bytes.** A V1 TurnstileExit has `ct0[0..16]=b"GRAMEXIT/V1\0\0\0\0\0"` (16 bytes, first byte `0x47`, strictly disjoint from Normal's `0x01`), `ct0[16..64]=exit_openings_digest_v1(g_pool1,openings)`, and `ct0[64..1852]=0`; `ct1=[0u8;1852]`. The opening record is value u64 LE, pk DigestV1, rho4, rcm4 (88 bytes each); the digest is frozen `sponge_v1(H_EXIT_V1=0x1008, g_pool1 || opening0 fields || opening1 fields)` where each opening's fields are four u16 value limbs, pk12, rho4, rcm4 (60 inputs). `validate_turnstile_exit_v1` recomputes both frozen note commitments using `hash_note_v1`, rejects duplicate commitments, validates exact magic/digest/zero tail/zero ct1 and positive checked sum, inserts both nullifiers, does not insert outputs in pool_v1 and records the public ExitClaim. `classify_tx_kind_v1` is constant-time/panic-safe: Normal requires both first bytes `0x01`; TurnstileExit requires the exact magic, any canonical digest slot, zero tail and all-zero `ct1`; otherwise Invalid. Old `GRAM/V0/EXIT` bytes are explicitly not V1 and are Invalid.

**Storage schema v2 and statement boundary.** `gram-storage` uses a v2 schema tag; SHA-512 commitment trees are replaced by exact depth-32 Poseidon1 `DigestV1` trees (including the CRITICAL-1 frontier rule: never zero a left sibling on a right append/activation), and the nullifier table/trie keys are 48-byte canonical nullifiers with `H_tag("gram/v1/nf-leaf", key48)`/depth-bound branch hashes and exact undo. The immature table/UndoBlock stores a bounded `Vec<DigestV1>` (1..=128) per height slot. Block bodies carry regular transactions as `(StatementV1, ct0:[u8;1852], ct1:[u8;1852], ProofV1<=524288)`; static validation checks `ct_binding_digest_v1(g_pool1,ct0,ct1)` equals the statement, `statement.g_pool1==g_pool1`, anchor membership in the parent 2,000-root window, unspent nullifiers, unique outputs and exit rules. `RealProofV1Verifier` calls the frozen `verify_spend_v1` directly with no mock path; `test-utils` remains default-off. The Phase A2 invariants remain normative: `better_work` equal-work smaller-ID tie-break, resumable poison abort phases/failpoints, composite `(txid||proof_record)` proof receipts binding statement+proof, startup state-root/genesis validation, bounded codec allocations and RootRef leaf depth zero.

**Scope of Rev 2.** V1-2 migrates `gram-pow` and `gram-storage` only. `gram-wallet`, `gram-mempool`, and their Phase A3 DAG remain pool_v0/old-API until Phase V1-3; they must not be used with a V1 storage schema. The archived pool_v0 code is preserved at tag `pool-v0-archive`. No guest/verifier/pinned ID change is made by this revision.

The key words MUST, MUST NOT, REQUIRED, SHOULD and MAY are to be interpreted as in RFC 2119. All multi-byte integers are unsigned little-endian unless explicitly stated. `H(x)` is SHA-512. `H_tag(tag, parts) = SHA-512(tag || 0x00 || parts)` with the parts concatenated in the listed order. All parsing is canonical: non-minimal integers, trailing bytes, non-canonical lengths and invalid encodings MUST be rejected. No consensus rule uses floating point, wall-clock time during validation, locale, randomness, hash-map order or unbounded recursion.

## 1. Goals, non-goals and fixed security properties

Gram is a valueless-testnet-stage, post-quantum shielded-value PoW chain with no premine, no committee and no trusted setup. Anyone may mine by finding an Argon2d tag below a publicly determined target. Blocks are selected by cumulative work, not by signatures. The consensus node validates **hashes, Argon2d, canonical encodings, the existing STARK, and public supply arithmetic**; it MUST NOT link a lattice-signature verifier or proving system.

Preserved unchanged:

- the audited `gram-zk-verifier` crate, its exact 547-byte `gram/v0/statement`, exact 223,007-byte canonical proof, SHA-512/Poseidon2 profile and Tier-T caveats;
- `relation/` and `methods/guest/`, including dummy-input rules, exact 2-in/2-out arithmetic, raw 547-byte `env::commit_slice(&statement)`, branchless Merkle path and intra-transaction uniqueness;
- the existing note/address/nullifier/commitment formulas, fixed 1,852-byte ciphertext, non-circular `T_j`, ML-KEM-1024 note encryption, AES-256-GCM plaintext and `gram-wallet` trial scanner.

**Guest stability is a hard gate:** this design adds no guest or relation change. `PINNED_GUEST_IMAGE_ID` remains `[1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382, 3352463741, 1645606516]`; no new image ID is authorized. The new pool domain is derived outside the guest as specified in §5. If implementation discovers that these semantics cannot be obtained without changing the guest, work MUST stop for a new approval and a complete rebuild/cycle/verifier audit.

Non-goals: instant finality, anonymity of miners or public coinbase outputs, ASIC-proof mining, private P2P identity, a trustless Tier-M bridge, snapshot sync, delegated mining pools and a formal proof of the inherited cryptography.

## 2. Fixed parameters

| Symbol | Normative value | Meaning |
|---|---:|---|
| `T` | 120 s | target inter-block spacing |
| `MAX_TARGET` | `2^244 - 1` | easiest permitted target; genesis target |
| `ASERT_HALF_LIFE` | 172,800 s (2 days) | integer ASERT response half-life |
| `MAX_BLOCK_BYTES` | 8,388,608 | entire canonical block encoding |
| `MAX_REGULAR_TXS` | 8 | proven non-coinbase transactions per block; coinbase is separate |
| `H` | 1,051,200 blocks | approximately 4 years at `T`; halving interval |
| `W` | 2,000 | canonical anchor roots retained |
| `MATURITY` | 100 blocks | coinbase activation delay |
| `MAX_PROOF_BYTES` | 223,007 | exact canonical proof bytes |
| `STATEMENT_BYTES` | 547 | exact statement bytes |
| `ATOMS_PER_GRAM` | 100,000,000 | 8 decimal places |
| `GENESIS_TIME` | launch parameter | finalized immediately before mainnet launch; the current planning placeholder is 2027-01-01T00:00:00Z (1,798,761,600) |

`262,800` blocks per 365-day year gives 4.0 halving intervals per 4 years. A 100-block maturity is 3 h 20 min; the 2,000-root window spans 2 days 18 h 40 min. The 2-minute spacing bounds sustained full-block bandwidth to about 0.121 MB/s (≈0.97 Mbit/s) plus headers and relay overhead, rather than the 1.46 Mbit/s and 2.1 million headers/year of a 15-second chain.

## 3. Chain identity, header and work

### 3.1 Validator-free chain ID

Mainnet network name is UTF-8 `gram-mainnet-v0`. `GENESIS_SEED` is the first 32 bytes of `H("gram/v0/genesis-seed/mainnet")`. There are no validator keys in genesis, `g`, mining or any consensus message.

```text
g = H_tag("gram/v0/chain-id",
          len(network_name) as u16 || network_name ||
          GENESIS_TIME as u64 || GENESIS_SEED)
```

`len` is the byte length. The network name and seed are distinct publics from any token sale or allocation. Genesis has no allocations. Changing any of these constants is a new chain, not a fork of this one.

### 3.2 Exact block header

The header is a fixed **316-byte** structure and is also the Argon2d password:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `version` = 1 |
| 4 | 64 | `g` |
| 68 | 8 | `height` |
| 76 | 64 | `parent_block_id` |
| 140 | 8 | `timestamp` seconds since Unix epoch |
| 148 | 32 | `target` as a little-endian `u256` |
| 180 | 8 | `nonce` |
| 188 | 64 | `state_root` after this block |
| 252 | 64 | `tx_root` |
| 316 | | end |

`block_id = H_tag("gram/v0/block-id", header[0..316])`. A block's `tx_root` is a Merkle commitment to the canonical coinbase ID and the regular transaction IDs, in block order. `tx_leaf(id) = H_tag("gram/v0/tx-leaf", id)`; for `n>0` leaves `L[0..n]`, the root is `MerkleSplit(L)` where an odd tail is carried unchanged and an internal node is `H_tag("gram/v0/tx-node", left || right)`. This split rule is unambiguous and MUST NOT duplicate an odd leaf. Empty root is `H_tag("gram/v0/tx-empty", [])`. Regular `txid` is the existing proof-independent effect ID; coinbase ID is `H_tag("gram/v0/coinbase-id", canonical_coinbase_bytes)`. A second transaction with the same effect ID in a block is invalid.

Genesis is the uniquely determined header at height 0 with `g`, parent `0^64`, `GENESIS_TIME`, `target=MAX_TARGET`, `state_root` equal to the canonical empty pool_v0 state root, `tx_root` empty, and the least `nonce` in `0..2^64` satisfying PoW. Its block ID is the first parent. Height 0 has no coinbase and subsidy 0. A miner unable to find the deterministic genesis nonce has an implementation error, not a different genesis.

### 3.3 Argon2d proof of work

PoW uses pure-Rust RustCrypto **Argon2d, version 0x13**, not Argon2id and not RandomX. Headers are public, so the data-independent first pass of Argon2id buys no password side-channel protection while weakening memory-hardness at one iteration. Argon2d makes the first-pass memory indices data-dependent. This is a fair-launch CPU/memory cost, **not** an ASIC-proof claim; 8 MiB may be implemented efficiently by GPUs or fixed-function hardware.

Normative invocation:

```text
password = header[0..316]                 (exact bytes, not hex)
salt     = first 32 bytes of H_tag("gram/v0/pow/salt", [g])
ad       = first 32 bytes of H_tag("gram/v0/pow/ad", [g])
secret   = empty
Argon2d(version=0x13, m_cost=8192 KiB, t_cost=1, p_cost=1, tag_length=32)
```

The 32-byte tag is interpreted as `pow_value = u256::from_little_endian(tag)`. A header is valid iff `1 <= target <= MAX_TARGET` and `pow_value <= target`. Mining changes only `nonce` and retries; a 64-bit nonce exhaustion MUST change a body/timestamp through normal block construction, not wrap. Verification MUST recompute the tag and MUST NOT trust a compact target encoding (there is none).

Native-reference acceptance gate before Phase A2: median Argon2d verification on the declared reference CPU MUST be below 10 ms, measured with the same allocator/thread settings as the node. This is an engineering gate, not a consensus parameter; consensus uses the exact function above regardless of measured time.

### 3.4 Integer-only ASERT

The DAA is anchored to the **actual observed timestamp of Block 1**, not to the scheduled `GENESIS_TIME`; a delayed launch therefore grants no free low-difficulty blocks. `GENESIS_TIME` is finalized immediately before launch and is only the genesis header's timestamp/chain-ID input. The DAA has no recursive target or signed solve-time state. It is intentionally not LWMA: timestamp oscillation cannot feed back into a weighted recursion. Block 1 has `target=MAX_TARGET`. For every block height `h>=2`, with parent `p=h-1`, parent timestamp `t_p`, and Block 1 timestamp `t_1`, define the signed integer:

```text
D = t_p - t_1 - (h - 2) * 120    (seconds)
```

`D` is not a per-interval solve time and could be negative, zero or positive. **If `D >= 0`, `target_next=MAX_TARGET` immediately** (no exponent computation). If `D < 0`, compute `E = floor_div(D * 2^32, 172800)` using mathematical floor; `E` is negative. Clamp negative `E` to `[-244*2^32, 0]`, so difficulty never hits an artificial 32-half-life ceiling before the target reaches one. Let `n = floor(E / 2^32)` (negative or zero) and `F = E - n*2^32`, so `0 <= F < 2^32`.

The fixed-point factor is `P(F)` in Q32 with integer constants:

```text
A1 = 2986841303
A2 = 974731910
A3 = 332319709
P(F) = floor( (2^128 + A1*F*2^64 + A2*F^2*2^32 + A3*F^3) / 2^96 )
```

This is the cubic `1 + A1/2^32*f + A2/2^32*f^2 + A3/2^32*f^3`, with exact `P(0)=2^32`; it approximates `2^f` within about 2.5e-4. The approximation is the consensus function, not an implementation suggestion. Its tiny boundary discontinuity is deterministic and accepted.

For `target_anchor = MAX_TARGET`:

```text
if n >= 0: candidate = floor(MAX_TARGET * P(F) * 2^n / 2^32)
if n < 0:  candidate = floor(MAX_TARGET * P(F) / (2^32 * 2^(-n)))
target_next = clamp(candidate, 1, MAX_TARGET)
```

**Every** block `h>=2` MUST carry exactly `target_next` computed from Block 1's timestamp, its parent's timestamp and its height, not from its own timestamp or previous target. Block 1 has `target=MAX_TARGET`. Genesis's own target is fixed and not DAA-derived. All products use at least 512-bit checked arithmetic before the specified floor and clamp; overflow is an implementation error, never wrapping.

ASERT examples for a negative `D` computed relative to Block 1's timestamp. The table prints the integer target as exactly 64 big-endian hexadecimal digits for readability; the header stores its **byte reverse** (little-endian `u256`):

| `D` seconds | Next target |
|---:|---|
| 0 | `000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` (clamp at max) |
| -43,200 | `000d7478f467ffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| -86,400 | `000b501f943fffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| -172,800 | `0007ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| -259,200 | `0005a80fca1fffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| -345,600 | `0003ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| +43,200 | `000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` (clamp) |

The table fixes the integer; conformance tests serialize it as `u256::to_le_bytes` (first byte is the last pair of hex digits above).

### 3.5 Time validation and fork choice

`MTP` is the median of up to the previous 11 block timestamps (all available before height 11, including genesis). For an even-length list the convention is explicitly the **upper median `sorted[len / 2]`** (matching Bitcoin Core and `gram-pow`), so early heights 2, 4, 6, 8 and 10 are unambiguous. The **only deterministic timestamp consensus bound is `timestamp > MTP`**. There is deliberately **no MTP-coupled future upper bound**: at steady state the 11-block median is six intervals (720 s) behind, so a cap such as `MTP+600 s` would forbid honest 120-second blocks and force ASERT permanently negative. Future-time enforcement uses local adjusted wall-clock time only: relay requires `timestamp <= local_adjusted_time + 600 s`; a node MAY retain/accept a future-stamped block as a local candidate only up to `local_adjusted_time + 7,200 s`, and MUST reject anything beyond +7,200 s. Neither bound is ever added to MTP or used in ASERT. MTP uses raw u64 seconds with no saturating arithmetic. Miners SHOULD use current adjusted time; ASERT never depends on a per-block negative solvetime.

Each block contributes `work = floor(2^256 / (target + 1))`, accumulated as checked `u256`. A candidate branch is better iff its cumulative work is greater; equal work breaks by the lexicographically smaller tip block ID. To keep the accumulator in `u256`, a sum that would exceed `u256::MAX` saturates at `u256::MAX`; saturated ties use the same block-ID rule. Reaching saturation requires infeasible work and has no practical security effect. PoW validity and cumulative work are checked using headers alone.

## 4. Blocks, fair-launch emission and shielded coinbase

### 4.1 Block body and caps

The canonical block body is `header || coinbase_v1 || tx_count:u8 || regular_tx[tx_count]`. `tx_count <= 8`; every regular transaction is the existing exact 2-input/2-output form with fixed 1,852-byte ciphertexts and a 223,007-byte proof. Each input/output nullifier and commitment MUST be pairwise distinct within the transaction and across the block after accepted effects are overlaid. Fees are public and each is in `[1, 2^32-1]`. The entire body plus header MUST be `<= 8,388,608` bytes. A block with an invalid header, body size, tx count, proof, state transition, coinbase accounting or duplicate effect is invalid in full; partial application is forbidden.

### 4.2 Emission: no premine, six halvings, permanent tail

For height `h>=1`, `era(h) = min(floor((h-1) / 1,051,200), 6)`. The subsidy in atomic units is `R(h) = 5,000,000,000 >> era(h)` (arithmetic right shift; each value is exactly divisible). Height 0 has no subsidy; heights 1..1,051,200, ..., 5,256,001..6,307,200 have eras 0..5; from height **6,307,201** onward era is capped at 6 and the reward is **78,125,000 atoms = 0.78125 GRAM/block forever**. There is no cap, foundation reserve, team reserve, protocol treasury or governance mint.

| Era | Heights | GRAM per block | Atomic units |
|---:|---|---:|---:|
| 0 | 1..1,051,200 | 50 | 5,000,000,000 |
| 1 | 1,051,201..2,102,400 | 25 | 2,500,000,000 |
| 2 | 2,102,401..3,153,600 | 12.5 | 1,250,000,000 |
| 3 | 3,153,601..4,204,800 | 6.25 | 625,000,000 |
| 4 | 4,204,801..5,256,000 | 3.125 | 312,500,000 |
| 5 | 5,256,001..6,307,200 | 1.5625 | 156,250,000 |
| 6+ | 6,307,201 onward | 0.78125 | 78,125,000 (tail) |

The six pre-tail eras issue exactly **103,477,500 GRAM** over 24 years at 120 s blocks. Tail issuance is about **205,312.5 GRAM/year** (262,800 blocks), deliberately funding long-run PoW security without a cap. At 8 decimals these integers are exact; no rounding rule is needed.

### 4.3 CoinbaseV1: publicly auditable mint into shielded notes

The coinbase is a consensus object, not a normal proven transaction and never has nullifiers:

```text
CoinbaseV1 {
  version: u8 = 1,
  height: u64,                 // MUST equal header.height
  subsidy: u64,                // MUST equal R(height)
  fees_total: u64,             // MUST equal sum of regular tx fees in this block
  outputs: [CoinbaseOutput; 2],
}
CoinbaseOutput {
  value: u64, address:A[64], rho[32], rcm[32], C[64], ct[1852],
}
```

All integers are canonical. The canonical coinbase wire bytes are exactly 4,129 bytes: `version u8 || height u64 || subsidy u64 || fees_total u64 || output[0] || output[1]`, where each output is `value u64 || A[64] || rho[32] || rcm[32] || C[64] || ct[1852]` (2,052 bytes). Parsers MUST require exactly 4,129 bytes, version 1 and fixed 1,852-byte ciphertext slots; trailing or shifted bytes are invalid. `coinbase_id = H_tag("gram/v0/coinbase-id", canonical_bytes)`. `subsidy + fees_total` and each sum are checked (no wrap). The two values MUST sum exactly to that total; total reward MUST be positive and a coinbase block MUST have `height > 0` (height 0 is only the coinbase-free genesis). The two output commitments MUST be distinct, eliminating duplicate leaves from the one coinbase. `C` MUST equal the existing note commitment for `(version=0, asset=0, value, A, rho, rcm)` using the pool_v0 context of §5. `ct` MUST be exactly 1,852 bytes and use the existing note encryption layout; validators do not possess the recipient secret and therefore validate its framing/commitment consistency, not that the miner's ciphertext decrypts. A malformed ciphertext can only make the miner's own reward hard to scan.

Coinbase carries **public openings** `(value,A,rho,rcm)` in addition to ciphertext. This is deliberate: no ZK proof is needed to audit minting, and any observer can recompute both `C` and reward conservation. It is a disclosed privacy loss: coinbase notes and recipients are publicly linkable, and a miner revealing a fresh address in one coinbase may later be correlated by amount/timing. Sending a reward through a normal shielded transaction does not give it coinbase public-opening status.

Validation MUST check `subsidy`, `fees_total`, two-value sum, all `C` recomputations and canonical lengths. Duplicate output commitments anywhere in the block are invalid. There are no coinbase input proofs, no miner signatures and no block reward transaction in the regular tx list.

### 4.4 100-block maturity without a guest change

For a block whose height is `h_create`, coinbase commitments are not inserted into the spendable commitment tree at creation. They are stored with value and public opening in one of the 100 fixed immature buckets indexed by `h_create mod 100` (two commitment slots per bucket). `immature_queue_root` commits to all 100 buckets.

At the **start** of a later block `h_current`, before processing regular transactions, if `h_current > 100`, outputs created at height `h_create = h_current - 100` are activated: append their two commitments in output-index order to the depth-32 spendable tree, add their value to the mature ledger and clear that bucket. This block's new coinbase outputs are then stored into bucket `h_current mod 100` with due height `h_current + 100`. Thus a coinbase created at `h_create` activates at the start of `h_current = h_create + 100`; it changes the post-block root of `h_current` but not that block's parent anchor history. A transaction in `h_current` can only prove an anchor from the parent history, which cannot contain a commitment first activated in that block, so the first eligible spend is block **`h_create + 101`** (equivalently `h_current + 1`). Wallet maturity labels creation `h_create` plus 100 blocks, with first spend at `h_create + 101`.

Coinbase commitments are not leaves before activation, so no proof can spend them early. Activation is public, deterministic and proof-free. A reorg removes activated leaves and immature bucket entries via §6 undo logs.

### 4.5 Supply ledger: the exact conservation law

Public cumulative counters are `subsidy_issued`, `coinbase_value` (subsidy plus reminted fees), `fees_charged`, `fees_reminted`, `exit_claims`, and `burned`. Per block `coinbase_value` increases by `subsidy + block_fees`, `fees_reminted` by `block_fees`, and `fees_charged` by the same amount. `subsidy_issued` increases by `R(h)`. With no explicit burn transaction in pool_v0, `burned=0`; the field exists only for a future defined burn rule.

At every block boundary all MUST hold using checked arithmetic:

```text
fees_reminted == fees_charged
active_and_immature_pool_value
    == coinbase_value - fees_charged - exit_claims >= 0
total_supply == active_and_immature_pool_value + exit_claims + burned
             == subsidy_issued
```

Here `active_and_immature_pool_value` counts spendable note values plus the not-yet-activated coinbase values. Fees are taken from transaction inputs and paid to the miner in the same block's coinbase; they are not destroyed. The public aggregate is auditable from counters even though individual normal note values stay hidden. A negative intermediate or final value invalidates the block.

## 5. Pool_v0, public turnstile and reorg-safe state

### 5.1 Pool context without changing the relation

`pool_id=0` is the only live pool. Its context is:

```text
g_pool0 = H_tag("gram/v0/pool-context", [g, 0x00])
```

The wallet, note functions and existing guest relation receive `g_pool0` wherever the Phase 2/3 specification called `g`. The node verifies that every transaction's 547-byte statement carries exactly `g_pool0` and the frozen statement layout; it separately checks the chain ID in the header and block rules. Thus a proof for another chain or future pool context is rejected without modifying the guest, while the commitment and nullifier domains remain separated. All existing addresses and notes are re-derived for this new context; no BFT-chain note or key is carried over. Future `pool_v1` MUST use a distinct context derived with its version and MUST NOT share leaves, nullifiers or proofs.

### 5.2 Public exit and migration turnstile

A normal transaction kind `Normal` retains the exact proof-only 2-in/2-out transition: both inputs' nullifiers are inserted in the nullifier SMT, both output commitments are appended to pool_v0, and the proof enforces value conservation and fee. Let `EXIT_CT_MAGIC = b"GRAM/V0/EXIT\x00\x00\x00\x00"` (exactly 16 bytes). `Normal` MUST reject any transaction whose `outputs[0].ct[0..16] == EXIT_CT_MAGIC`; its ciphertexts otherwise keep the existing wallet encryption format.

A second kind `TurnstileExit` is an explicit public-boundary transaction in the same fixed arity. It has two input nullifiers and two output commitments, the same STARK and the same 547-byte statement, but its extra canonical `exit_openings[2]` each reveal `(value,A,rho,rcm)` and the node recomputes each `C`. Its canonical openings encoding is exactly 272 bytes: for output `j=0,1` in order, `value` as u64 LE, `A[64]`, `rho[32]`, `rcm[32]`. It MUST satisfy all of:

1. both input nullifiers are absent and **both are inserted into the nullifier SMT** exactly as for Normal; normal duplicate/nullifier/commitment checks apply;
2. the proof verifies against `g_pool0`, the exact anchor and the transaction statement; the disclosed output values are the values whose commitments the proof binds, and the public `exit_value = v0 + v1` satisfies **`v0 + v1 > 0`**; each is `u64` and the sum is checked;
3. the outputs are **NOT inserted into the pool_v0 commitment tree or immature queue**; instead one `ExitClaim {txid, height, v0, v1, exit_value, openings_digest, nf0, nf1}` is written to the public exit ledger, keyed by `txid`, and `exit_claims` increases by `exit_value`;
4. the public fee is still in the statement and accounted as a regular fee; the value and fee conservation is established by the unchanged STARK.

The kind is **cryptographically bound without changing the guest** through `outputs[0].ct`, which is already hashed into `Hct_0` in the frozen 547-byte STARK statement. `TurnstileExit` MUST set exactly:

```text
outputs[0].ct[0..16]  = EXIT_CT_MAGIC
outputs[0].ct[16..80] = H_tag("gram/v0/exit-openings", canonical_exit_openings)
outputs[0].ct[80..1852] = 00 repeated 1,772 times
```

The tag/hash occupy the KEM-ciphertext region of the fixed 1,852-byte slot and therefore the exit output is deliberately not an ML-KEM-encrypted spendable note; its public opening is authoritative. `TurnstileExit` MUST also set **`outputs[1].ct == [0u8; 1,852]`**; a non-zero second ciphertext is invalid. Both exit output commitments MUST be distinct and MUST equal recomputed `note_commitment(g_pool0,0,0,value,A,rho,rcm)` from the disclosed openings; otherwise any guest-valid small spend could forge an arbitrarily large public ExitClaim. `Normal` rejects the magic and `TurnstileExit` requires the complete pattern (including the openings digest and zero tail); the node also verifies `Hct_0` against the exact bytes and the 547-byte statement. Because any change to these bytes changes `Hct_0` and invalidates the STARK, a miner cannot strip `exit_openings`/the tag and reinterpret an exit proof as Normal, nor relabel a Normal proof as TurnstileExit. There is no kind-relabeling availability exception. A confirmed transaction has one kind and one effect; both branches consume the same input nullifiers and only the protocol-selected branch inserts outputs.

Exit claims are public migration receipts, not spendable notes in pool_v0 and not yet value in any new pool. A future `pool_v1` becomes enabled only by a coordinated protocol upgrade that atomically consumes claims once and mints v1 according to its own proof/accounting rules. No v1 mint exists in this revision. The invariant `entered_v0 = coinbase_value`, `exited_v0 = exit_claims`, `remaining_v0 = active_and_immature_pool_value`, and `remaining_v0 + exited_v0 = coinbase_value - fees_charged = subsidy_issued - burned` is public. If pool_v0 is deprecated for a Tier-M backend, an auditor can compare claims issued to value imported into v1 from genesis without trusting a bridge operator. This makes migration accountable; it does not itself make Tier-M secure.

### 5.3 Incremental O(log N) commitments

The authoritative state is no longer an in-memory sorted commitment/nullifier set. The state root is:

```text
state_root = H_tag("gram/v0/state-root", [
  g_pool0, pool_id=0, height,
  commitment_root, nullifier_root, anchor_ring_root,
  immature_queue_root, exit_ledger_root,
  subsidy_issued, coinbase_value, fees_charged, fees_reminted,
  exit_claims, burned, pool_version=0
])
```

All counters use fixed-width u128/u64 encodings in that preimage. State root 64 bytes commits every component needed to audit supply and migration.

- **Commitment tree:** existing depth-32 SHA-512 tree over commitments, cached frontier of 32 sibling hashes, append is O(32) and root O(1). Capacity is `2^32` leaves. Empty leaf/subtree domain hashes are the existing `gram/v0` formulas; `empty-leaf` is `H_tag("gram/v0/empty-leaf",[g_pool0])`.
- **Nullifier set:** a **path-compressed (compact radix) binary SMT** keyed by the full 512-bit (64-byte) nullifier, bit positions MSB-first; full keys are never truncated. Empty root is `H_tag("gram/v0/nf-empty", [])`; a compressed leaf for key `k` is `H_tag("gram/v0/nf-leaf", k)`. A branch exists only at a bit depth where both child prefixes occur and is `H_tag("gram/v0/nf-node", [depth as u16 BE, left, right])`; single-leaf subtrees collapse to the leaf hash, and a branch's children may be leaves much deeper than the next bit. The `(depth,left,right)` hash binds position and branch structure; the leaf hash binds the remaining full key. This is the unique canonical compressed trie for the set (no unary internal nodes, no duplicate leaf). Inserting one new key adds exactly one leaf and at most one branch, splitting at the first differing key bit; no 512-depth path nodes are materialized. Ancestor branch hashes on the O(log N) compressed root-to-leaf path are recomputed and persisted as hash-field updates, so full-block undo stores the changed ancestor hashes and at most two structural nodes, not 512 nodes/values. The root is O(log N) in the number of spent nullifiers; membership is a redb key lookup plus the compressed path. There is no whole-set sort and no default-zero 512-level subtree materialization.
- **Anchors:** fixed 2,000-slot ring indexed by `height mod 2000`, storing each block's post-block commitment root; a depth-11 tree over the slots yields `anchor_ring_root`. At genesis slot 0 is the empty commitment root. Updating one slot is O(11). A transaction anchor MUST equal one of the post-block commitment roots of the parent's last 2,000 heights, including the parent; current block's root is not an admissible anchor.
- **Immature queue:** fixed 100 buckets × two commitments, committed by a small Merkle tree. Update/activate is O(log 200); no unbounded queue scan.
- **Exit ledger:** append-only Merkle tree/summary keyed by txid with claim values and openings digest, O(log C) append. Its root and cumulative `exit_claims` are in state_root.

No block processing may call a function that sorts all commitments or nullifiers. The old `state_root` is retired with the testnet state implementation.

### 5.4 `gram-storage`: redb schema and crash-safe undo

`gram-storage` is the sole authority for durable state and uses pure-Rust `redb` with one writer and atomic ACID transactions. It owns at least these logical tables (names may be namespaced, but keys/values must be versioned and canonical): `meta` (network `g`, schema/pool version, tip height/id/state root, counters), `headers`, `blocks`, `cumulative_work`, `commitment_leaves` and sparse-tree nodes/frontier, `nullifiers`/SMT nodes, `anchors`, `immature`, `exit_claims`, `verified_proofs`, `undo`, and `reorg_journal`. Values are canonical binary; no human-readable serialization is consensus input.

Saving a newly connected block—header, full body, cumulative work, all tree/node/anchor/queue/ledger writes, counters and the undo record—MUST occur in **one redb write transaction committed with immediate durability**. A block is visible as tip only after commit. Reverting one block similarly atomically restores the prior tip and state. Readers see only committed state.

Each `UndoBlock` stores enough before-images to be independent of replay: prior tip/id/work/state root, prior commitment frontier and leaf count, prior nullifier SMT root plus node keys/values created by this block, prior anchor slot values and ring root, prior immature buckets touched, prior exit-ledger root/claim count, prior supply counters and prior pool version, plus block-specific activated leaves and nullifier list. A length-prefixed SHA-512 integrity tag covers the undo bytes; mismatched/corrupt undo aborts recovery rather than guessing.

A deep reorg is explicitly journaled and resumable. Before the first rollback, one metadata transaction writes a `ReorgJournal {from_tip, target_tip, common_ancestor, phase}`. Blocks of both branches are already persisted by block ID; a disconnected branch body is never deleted until no journal references it. Each rollback/attach is its own atomic transaction updating the journal cursor. On crash, startup reads the journal and continues from the persisted cursor; it MUST NOT serve a new tip or accept mempool work until recovery completes. If the old/new branch is unavailable, the node remains at its last consistent commit and reports recovery required; it never exposes a mixed root. After the common ancestor is restored and all target branch blocks attached/validated atomically, a final transaction clears the journal. RPC snapshots and miners see only committed tips. Reorg depth is not artificially capped; resource policy MAY stop serving work but MUST NOT silently corrupt chain state.

The applier is serial (one block transaction at a time). The block candidate's transaction set is prechecked against cumulative in-block effects, and any later failure rolls back the entire redb write transaction. No partial state index or proof verification result is consensus state.

## 6. Reorg-safe wallet and mempool

### 6.1 Wallet

The wallet persists, per scanned height, block ID, parent ID, block work, note creations, nullifier spends, activation events and its last common-ancestor checkpoint. On a parent/block-ID mismatch it walks backward to the last common ancestor, removes notes created only on the orphaned branch, restores notes marked spent only there, removes orphaned nullifier/reservation state, and rebuilds its depth-32 witness paths from its authenticated commitment log. It refuses to treat a note as spendable until its own creation/activation block is on the chosen canonical ancestor chain.

The default **spend confirmation threshold is 6 blocks (≈12 minutes)**. High-value or reorg-sensitive payments SHOULD wait longer (12 blocks ≈24 minutes and ongoing work monitoring); there is no absolute finality. Coinbase maturity is protocol-enforced at 100 blocks (≈3 h 20 min), and wallets MUST additionally require 6 canonical confirmations on the maturity activation before offering a coinbase note as spendable. A pending spend records its exact anchor root and anchor height. If that anchor is orphaned while inputs remain unspent, the wallet rebuilds the witness against the new canonical root, re-generates the STARK proof and replaces the mempool effect; if an input is already spent on the new chain, it drops the transaction and reports the state change. It never reuses an orphaned-anchor proof.

### 6.2 Mempool resurrection and bounded re-verification

Mempool verification stores a receipt keyed by `(txid, SHA-512(statement), SHA-512(proof))` only; the cached verification is valid solely for those exact bytes. On a block disconnect, non-coinbase transactions move to a bounded `orphan_pool`, not directly into the verify queue. Before resurrection the node checks the new canonical chain: drop a transaction whose nullifier is spent in the canonical chain, whose commitment conflicts with a canonical note or accepted effect, whose anchor is no longer in the new parent's 2,000-root window, or whose txid is already confirmed. Eligible transactions are ordered by fee rate then txid, limited by an orphan budget of 32 transactions per disconnected block, and exact cached proof verifications do not invoke the STARK again. A transaction whose anchor was orphaned is not resurrected; its owner must submit a re-proof/new admission.

New submissions (including wallet re-proofs) use bounded proof workers, per-peer token buckets (8 concurrent/queued proofs, burst 8, 1 token/10 s), and a node-global token bucket of 32 proof starts per 10 s. A re-proof for an already-seen effect ID is charged one global token, allowed at most once per 6 canonical blocks, and has one outstanding job; the old proof is evicted on replacement. Cache is bounded to 8,192 receipt keys and 512 orphan entries, with deterministic LRU/eviction. Repeated shallow reorgs therefore cannot cause an unbounded automatic STARK wave: the reorg itself can resurrect only cached, still-valid proofs under the orphan cap, while any new anchor proof consumes the same peer/global proof budget as an ordinary submission. These limits are DoS policy, not transaction validity.

## 7. Open-internet transport, headers-first IBD and RPC

### 7.1 Anonymous encrypted transport and discovery

`gram-net` is a Tokio TCP implementation. It retires validator envelopes, validator-key registries and `ValidatorSession`; there are no signatures on consensus messages. Because no classical Noise/EC handshake is allowed, each connection uses an unauthenticated ephemeral **ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM** handshake from the existing `gram-crypto` wallet primitives. The handshake is KEM only: initiator generates an ephemeral keypair, sends public key and random nonce; responder encapsulates and returns ciphertext plus nonce; both derive directional keys with transcript binding to `gram-net-handshake-v1`, chain ID and both nonces. Keys are per-connection and erased on close. This provides encryption against passive observers and integrity of each frame after the handshake, but **does not authenticate a peer identity** and is not claimed MITM-resistant. Block/tx validity never relies on the channel; it relies on hashes, PoW and STARK. No ML-DSA, RSA, EC, Ed25519, X25519 or Groth16 code enters `gram-node`. `libcrux-ml-dsa` and `gram-consensus` MUST be absent from its normal/build dependency tree.

Unauthenticated KEM work is resource-metered before any expensive operation: at most 128 established peer connections (11 outbound slots, 117 inbound), 512 pre-authentication connection slots, 128 half-open handshakes, 4 half-open per subnet, and fixed 16 KiB receive/transmit scratch per pre-auth slot (≤8 MiB pre-auth scratch globally). A subnet is IPv4 `/16` or IPv6 `/48`; per-subnet token bucket permits burst 8 and 20 handshake attempts per 60 s, global listener bucket burst 256 and 2,000 starts per 60 s. Each TCP connection gets one handshake attempt, a 5-second deadline, and a maximum 4 KiB handshake frame; failed/stale slots are freed without allocating a task per byte. After the handshake a slot may allocate a single frame up to the negotiated maximum (control 1 MiB, block 9 MiB) from a global bounded frame budget; no length declaration allocates beyond `min(peer allowance, MAX_BLOCK_BYTES+header)`. Exceeded limits close and score the source. Established peer traffic also has per-subnet caps (8 total peers per IPv4 /16 or IPv6 /48) and a global per-send queue quota.

DNS seeds are a fixed signed-into-release list (not consensus). PEX exchanges at most 64 candidate endpoints per message, validates them against the same diversity limits and never immediately re-dials a failed endpoint. Bucket assignment is by source address network group (IPv4 /16, IPv6 /48) plus outbound/inbound class; selection randomizes within buckets and keeps at least two distinct groups for outbound peers where available. Persistent peers are encrypted endpoint records, not identities. Eclipse resistance is best-effort during low bootstrap (documented as a risk); DNS seeds are not a trust root for blocks, only discovery.

Peer misbehavior score starts at 0: invalid PoW/DAA/header, oversized/canonicality-violating frame and invalid proof are immediate 100 (disconnect/ban 24 h); unknown-but-well-formed data 5; unsolicited flood 10; decay 1 per clean minute. Ban list is bounded and persisted locally. A peer can never promote an unvalidated body to tip.

### 7.2 Headers-first IBD and compact relay

IBD is **headers first**. `getheaders` carries a locator and at most 2,000 requested headers. `headers` is a contiguous sequence of at most 2,000 316-byte headers plus a count commitment; each is validated for version, `g`, parent continuity, target equality under ASERT, PoW, MTP/future bound, canonical encoding and cumulative-work addition **before any block body is requested or any STARK verification is invoked**. Headers are stored by block ID; competing chains are ranked strictly by cumulative work (saturated tie rule §3.5), not by peer claim. Only after the best-work header chain is selected may the node request bodies, with at most 16 in-flight 8 MiB bodies global and at most 4 per peer. Downloaded bodies are stored, transaction-shape/state checked and STARK verified; a chain becomes the active tip only by atomic §5.4 connection. During IBD the node advertises only its actually validated active tip, never the best header tip as if fully validated.

After headers are current, inv/getdata announce block IDs and transaction IDs. Compact block relay sends the header, coinbase (public fields/C/ct), and deterministic short transaction IDs derived from `H_tag("gram/v0/compact-id",[block_id,salt])` with one salt per announcement; a missing transaction is requested by a bounded `getblocktxn` index list. A node MUST reuse its verified mempool/transaction store and MUST NOT put the 223,007-byte proof in an announcement or request a tx body from every peer when it already has the exact txid. Missing-tx requests are capped (at most 64 indices, one retry per peer) and invalid short-ID reconstruction falls back to full block fetch. Full block bodies are served only to validated peers under bandwidth quotas. Transaction relay is txid-first; the proof is fetched on demand and cached.

### 7.3 RPC boundary and light-wallet feed

`gram-rpc` is a distinct crate/server, not nested unboundedly in block validation. It exposes loopback HTTP JSON-RPC for node operators and a loopback WebSocket feed under three separate policy zones:

1. **Anonymous submission:** `submitrawtransaction` accepts only canonical tx bytes, no user/cookie/auth identity, no IP persisted in logs or database. Per-connection and global token buckets bound submissions and full-proof jobs (same proof budget as §6.2); response is txid/structural error only. Connections have short idle timeouts, request body max 8 MiB and no sender account. It may relay only after full verification through the normal mempool.
2. **Mining template:** `getblocktemplate` returns the header skeleton, target/height/parent, coinbase public template (miner supplies address bundle/public openings), regular txids+tx data, fee total and the fixed 8 MiB/8-tx limits. `submitblock` accepts a canonical block and enters the ordinary header/body/state checks. This interface is local-only (loopback plus owner-controlled bearer token in a file with restrictive permissions); no remote unauthenticated mining RPC is enabled in Stage A.
3. **Light wallet feed:** `subscribecompactblocks` streams only block ID/height/parent/work, coinbase C/ct, regular `(C_j, ct_j)` pairs and activation metadata; it never sends proofs, witnesses or 223,007-byte blobs. The server has per-connection ring buffer and drop/disconnect policy under slow readers. A light client MUST verify PoW/headers and its own note trial-decryption; it is not a full validator. IPs are not a durable identity; deployments SHOULD offer Tor/onion or local-only relay for stronger query privacy.

RPC never decides consensus validity. It returns bounded errors; no panics or full-state scans are reachable from malformed input. Mining is optional and not part of validation.

## 8. Crate migration and phased builds

**Unchanged / archive:** `gram-zk-verifier`, `relation/`, `methods/guest/`, their tests/KATs and guest ELF/hash; `gram-codec` canonical primitives remain compatible. `gram-crypto` keeps ML-KEM/AES/HKDF; ML-DSA may remain for wallet/CLI optional use but MUST NOT be selected by the node. `gram-consensus` is retired from active builds only after the PoW node has a successor; do not delete the archived BFT branch/tag.

**New crates:** `gram-pow` (header, Argon2d adapter, integer ASERT, work/genesis/emission math, canonical types), `gram-storage` (redb schema, atomic block/undo/reorg journal, incremental accumulator engines) and `gram-rpc` (three-zone local server and typed client). **Rewritten/modified:** `gram-state` becomes pure transition rules over a storage write transaction (no global sorting testnet root); `gram-tx` adds coinbase/exit/openings/public accounting while keeping existing 547/223,007 shapes; `gram-note` keeps formulas and adds public-opening helpers; `gram-wallet` adds reorg journal/witness rewind/reproof/maturity; `gram-mempool` adds orphan resurrection and proof budgets; `gram-net` and `gram-node` are rewritten without validator envelopes/consensus and with headers-first IBD; `gram-cli` gains miner/wallet/reorg/recovery commands but no signing validator role. Existing `phase4` BFT crates stay only in the archive tag.

No implementation may begin until this document is signed. Subsequent gates each require their listed test evidence plus an independent Antigravity adversarial sign-off; a failed gate blocks the next phase, and any guest change returns to spec approval.

- **A1 — PoW/genesis/emission baseline and native proof gate.** Implement `gram-pow` constants, canonical header/block/hash/tx-root, Argon2d, integer ASERT, MTP/future rules, cumulative work, genesis determination, emission and public coinbase validation, with official Argon2d KATs and exact vectors for every table in this document; fuzz canonical encodings, target arithmetic, DAA boundary/half-life, timestamp and subsidy. On *native hardware* (not the 7.8 GiB VM) run the first real Tier-T 223,007-byte Gram proof through `gram-zk-verifier` and record hash/claim/ELF. Gate: differential reference vectors, no panic, real proof end-to-end, and red-team pass.
- **A2 — redb/state/accumulator/turnstile gate.** Build storage, 32/512 trees, W ring, immature queue, exit ledger, atomic undo and resumable reorg journal. Differential test every table/root against a from-genesis model; add failpoints at every transaction boundary and power-loss process kills, dense random reorgs to depth beyond W, and verify `active + immature + exit + burned == subsidy_issued` and exact rollback equality. Gate: crash/reorg fuzz, no partial tip, turnstile one-kind tests and Antigravity review.
- **A3 — wallet/mempool reorg gate.** Integrate block-hash scanning, rollback/rewind/reprove, maturity and confirmation policy, orphan resurrection/cache/token buckets. Property-based wallet-vs-state oracles, spend-of-orphan, duplicate nullifier, reproof storm and repeated shallow reorg tests with bounded verification counts. Gate: no lost value/double spend across reorgs, budget never exceeded, and Antigravity reorg/DoS review.
- **A4 — network/IBD/RPC gate.** Tokio transport, KEM handshake limits, DNS/PEX diversity, headers-first ranking, body quotas, compact relay and the three RPC zones. Simulate slow/forking peers, eclipse/Sybil, handshake floods, malformed frames, huge length declarations, header-only resource caps and slow WebSocket readers. Gate: memory/CPU bounds, no body/proof fetch before PoW headers, privacy/log checks, Antigravity review.
- **A5 — integrated testnet and audit pack.** Assemble a real local mining node, verify real native proofs, run a low-difficulty multi-node open-internet soak, deep reorg/crash-and-recover cycles, wallet Alice→Bob flow and anonymous RPC; package reproducible vectors, KATs, logs, dependency tree, known limits and independent red-team report. Only this signed pack may be proposed as a mainnet candidate. It still does not remove Tier-T limits; Tier-M and the migration gate must be separately approved.

## 9. Honest threat model and open risks

**51% and probabilistic finality.** At launch hashrate can be rented or tiny; an adversary with majority hash power can reorg, double-spend its own confirmed payments, censor, starve honest miners and mine empty/fee-only blocks. PoW does not stop this. Confirmation guidance is probabilistic, not finality: 1 block ≈2 min, 3 ≈6 min, 6 ≈12 min (wallet default for ordinary value), 12 ≈24 min for high value, plus monitoring; the exact risk depends on adversary hash fraction and network delay. A miner can build privately and reveal a longer chain later. No social checkpoint is consensus.

**Mining centralization and DAA.** Argon2d 8 MiB with one pass is memory-hard but low-memory and may be GPU/ASIC accelerated; the design does not promise CPU-only fairness, ASIC resistance or equal issuance. Early block production can be concentrated. ASERT handles hashrate variation with a two-day half-life and Block-1 anchoring; timestamp manipulation within the MTP lower bound and local future-time policy, with majority hashpower, can bias short-term difficulty. Its cubic approximation is deterministic but not exact `2^x`; integer boundary discontinuities and clamping are consensus behavior. A perpetual 0.78125 GRAM tail is a deliberate persistent inflation/security budget, not a fixed-supply promise.

**Public coinbase and turnstile privacy.** Coinbase openings expose value, recipient A, rho/rcm and commitments; anyone can link miners and rewards even if ciphertext is well formed. Turnstile exits reveal output values/openings and value flow. The exit ciphertext prefix/hash binds the kind through the frozen `Hct_0` statement commitment, so a miner cannot relabel a proof; this protects intent at the cost of making the exit output deliberately non-encrypted/non-spendable. Light-wallet feeds reveal to the RPC operator which outputs are requested and expose IP/timing; compact-block short IDs leak mempool knowledge and are not a privacy mechanism. P2P encryption is anonymous ephemeral ML-KEM and does **not** authenticate peers or prevent active MITM/eclipse; bootstrap DNS seeds and PEX are discovery under adversary influence.

**Tier-T cryptography remains explicitly limited.** Poseidon2-over-BabyBear retains a roughly **247.255-bit candidate digest state** and about **2^82.42 BHT quantum-collision ceiling**, below a 128-bit PQ target. The prover/STARK and formal ZK/knowledge-extraction and QROM Fiat-Shamir claims are not human-cryptographer verified; ML-KEM-1024 recipient anonymity is not established by FIPS 203 IND-CCA; proof-only authorization means theft/inflation remain bounded by Tier-T soundness. **No native real Gram proof has yet been executed** (the VM attempt OOM-killed); this is an open verification obligation, not waived by this spec. Tier-M with ≥384-bit security and an independent audit is mandatory before value-bearing mainnet. The turnstile makes migration/public accounting auditable; it is not a security proof for either pool.

**Operations and economics.** redb is single-writer; a crash between reorg steps is recoverable only through the journal and sufficient disk/undo durability. There is no snapshot sync or stateless light client. Proof verification is expensive relative to header validation; mempool quotas are policy and can reject legitimate high-value/low-fee work under load. Wallet confirmation counts and maturity are risk parameters, not guarantees. Compact blocks depend on mempool state and fallback. The launch has no premine/VC allocation, which also means no funded full-time team: maintenance, audits and seed/peer bootstrap must be transparent and independently funded or volunteer-run without consensus privilege.

## 10. Normative conformance summary

- Header exactly 316 bytes; Argon2d v1.3 8,192 KiB/1/1/tag32; salt/ad/g as §3.3; `pow_value <= target <= 2^244-1`.
- `T=120 s`; `H=1,051,200`; six halvings; reward `5,000,000,000 >> min(floor((h-1)/H),6)` atoms; era6+ tail `78,125,000` atoms; pre-tail issuance `103,477,500 GRAM`.
- ASERT anchored to Block 1's actual timestamp/max with 2-day half-life, Q32 cubic constants `2986841303, 974731910, 332319709`, `D>=0 -> MAX_TARGET`, negative `E` clamp `[-244*2^32,0]`, exact floors §3.4; no LWMA and no signed clamp-to-one exploit. MTP is the only deterministic timestamp consensus bound (`timestamp > MTP`, no MTP-coupled upper cap); relay future `local_adjusted_time + 600 s`, maximum local acceptance `+7,200 s`.
- One coinbase (public openings, two values summing subsidy + fees) plus at most 8 regular tx; entire block ≤8,388,608 bytes; coinbase created at `h_create` activates at start `h_create+100`, first spend `h_create+101`; exit has `v0+v1>0`, both nullifiers inserted, no exit commitments in pool_v0, public claim, and `ct[0..16]=GRAM/V0/EXIT\0\0\0\0`, `ct[16..80]=H_tag("gram/v0/exit-openings",openings)`, zero tail; Normal rejects that magic. Nullifiers use a path-compressed 512-bit-key binary radix SMT with leaf `H_tag("gram/v0/nf-leaf",key)`, branch `H_tag("gram/v0/nf-node",[depth,left,right])`, one leaf plus at most one branch structurally added per key, and no 512-node materialization.
- State root commits all incremental roots/counters; redb block commit atomic/immediate; undo+journal resumable; anchor window 2,000.
- Wallet default 6 confirmations; coinbase 100-block protocol maturity plus 6 canonical confirmations; mempool orphan cap 32/disconnected block, proof budgets as §6.2.
- RPC: anonymous submission, local token-guarded mining template, proof-free light feed. Node: no validator/ML-DSA consensus path, no classical/prover crates, only hash+STARK block validation and anonymous KEM transport.
- Guest ID and verifier proof/statement encodings unchanged. Any deviation is a new specification and a new security review.
