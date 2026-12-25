# Gram Phase 2 Track A — Protocol Core & Independent Reference

**Branch:** `phase2-core` in `/home/gram/gram`. **Status:** Track A complete for review; paused before Phase 3. No proof backend, `r0vm`, wallet encryption, networking, node, or consensus code was added or modified. All Cargo invocations were capped at `-j 2` and no `cargo clean` was used.

## Shared ProofVerifier contract

The exact backend-neutral interface is in [`core/gram-tx/src/lib.rs`](../core/gram-tx/src/lib.rs):

```rust
pub trait ProofVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError>;
}
```

`canonical_statement` is the exact 547-byte journal from `Transaction::statement()`. A conforming verifier must reject every other length/layout, bind the complete statement and pinned verifier identity, and accept only canonical proof bytes. `ProofVerifyError` has `InvalidStatementLength`, `InvalidProofEncoding`, and `Rejected`. The trait returns no witness. The only mock is `#[cfg(test)] struct MockProofVerifier` inside `gram-tx`; it is not compiled into non-test builds. State tests define their own `#[cfg(test)] AcceptAll`; the vector generator's `AcceptAll` is a separate test-fixture binary and is not a production verifier.

## Crates delivered

| Crate | Delivered scope |
|---|---|
| `gram-codec` | Canonical typed binary `Encoder`/`Decoder`, fixed-width little-endian integers, `u32`-length byte vectors, bounded decode, strict trailing/EOF/bool/length rejection. No serde in consensus encoding. |
| `gram-types` | Size/version limits, domain tags, tagged SHA-512 helper, pre-state chain ID from protocol version, network label, ordered validator keys and nonce. No note/address/genesis-block hash enters `g`. |
| `gram-note` | Hidden address from `sk_spend`, `nk`, `h_ek`; SHA-512 note commitments; HMAC-SHA-512 nullifiers; sparse append-only depth-32 Merkle tree; paths; fresh dummy-note constructor; public value-zero predicate. |
| `gram-tx` | Fixed 2-in/2-out transaction, canonical encode/decode, 547-byte proof statement, proof-independent `txid`, proof verification boundary, test-only mock. |
| `gram-state` | Pre-state genesis chain ID, genesis tree/supply, 2,000-height genesis-clamped anchor window, inclusive expiry, fee bounds, cumulative block nullifier/commitment overlays, atomic block application, public burn and `unspent = G − B`. |
| `spec/reference` | Independent Python stdlib oracle that imports no Rust/generated code; recomputes every hash, path, statement byte, encoding, state root and negative rule. |
| `spec/vector-generator` | Deterministic Rust-side public vector generator. It is a test tool, not consensus code. |

The five core crates are backend-free. A `cargo tree -p gram-state --edges normal,build` scan contains only these crates, `sha2`, `hmac`, `digest`, `generic-array`, `typenum`, `subtle`, `block-buffer`, `crypto-common`, `cfg-if`, `cpufeatures` and build-time `version_check`. No `risc0*`, Arkworks, `rsa`, pairing or elliptic-curve package appears. Evidence: [core-dependency-tree.txt](../phase2/core-dependency-tree.txt).

## Canonical choices that Track B must match

These are the protocol constants implemented by the core; a proof backend that computes a different relation will not verify state transitions.

- Application/primitives tags are `gram/v0/spend`, `nfpk`, `ek`, `address`, `note`, `empty-leaf`, `leaf`, `node`, `nf`, `ct`, `txid`, `state-root`. `nf` uses `HMAC-SHA-512(nk, b"gram/v0/nf" || 0x00 || g || C)`.
- The proof statement prefix is exactly 17 ASCII bytes `gram/v0/statement`, followed by one zero byte. The remaining 529 bytes are `g || version(u8) || anchor_root || valid_until(u64 LE) || fee(u64 LE) || nf1 || nf2 || C1 || Hct1 || C2 || Hct2`. It is 547 bytes.
- An empty tree leaf is independently domain-separated as `H("gram/v0/empty-leaf", g)`. It is not `H_leaf(g, 0^64)`. This prevents an all-zero commitment value from having the same leaf hash as an empty slot. This is a Phase 2 hardening change from the Phase 1 lab and Track B must rebuild its relation with it.
- Address is `H_addr(g || ak || nfpk || h_ek)` with `ak=H_spend(g||sk_spend)`, `nfpk=H_nfpk(g||nk)`, `h_ek=H_ek(g||ek_kem)`. `A` is never a public wire field.
- Transaction wire order is `version(u8) || g || anchor_root || valid_until(u64 LE) || fee(u64 LE) || nf1 || nf2 || C1 || ct1 || C2 || ct2 || u32-length proof`. `txid` order is `g || version || anchor_root || valid_until || fee || nf1 || nf2 || C1 || ct1 || C2 || ct2`, hashed under `gram/v0/txid`, and excludes proof bytes. The full transaction includes proof bytes and a block commits the full bodies.
- `g` encoding is `u32 protocol_version || u32-length network_label || u32 validator count || ordered 64-byte validator IDs || u64 nonce`, hashed under `gram/v0/chainid`. A validator ID is `SHA-512("gram/v0/validator-id" || 0x00 || raw 2,592-byte ML-DSA-87 public key)`. Chain ID uses only pre-state config. Genesis allocations are applied after `g` is known.
- State root encoding and all state rules are in `gram-state`; its canonical digest includes chain ID, height, current tree root, burned/supply, sorted global commitments and sorted spent nullifiers. Sorting those sets is O(N log N) per call; this is a testnet-only scaling boundary and must be replaced by a maintained Merkle/accumulator commitment before any production use.
- A transaction ciphertext is exactly 1,852 bytes: 1,568-byte ML-KEM-1024 KEM ciphertext, 12-byte nonce, 256-byte zero-padded plaintext and 16-byte AES-256-GCM tag. The codec enforces that fixed width and never accepts a variable-length `ct_j`.

These domain choices are implementation-level constants within the Stage 0 Revision 3 blueprint. The proof-only relation and its security limitations are unchanged.

## Tests and vectors

Command run in `/home/gram/gram`:

```text
cargo test -j 2 -p gram-codec -p gram-types -p gram-note -p gram-tx -p gram-state
bash spec/reference/run_crosscheck.sh
```

**Rust result: 19 passed, 0 failed** across 3 codec, 3 note, 6 state, 5 transaction and 2 type tests. They include:

- codec roundtrip and five classes of malformed rejection (trailing bytes, EOF, invalid bool, oversized length, impossible length);
- 256 deterministic transaction encode/decode cases with proof-independent `txid` and statement;
- the exact 547-byte statement field offsets and length;
- test-only mock rejection of invalid statement length and wrong proof;
- chain-ID independence from allocations and domain separation;
- tree append/path recomputation and rejection of an out-of-range index;
- hidden-address/commitment/nullifier binding;
- genesis state root, fee inclusivity at both bounds, expiry inclusivity, supply underflow atomic rejection, same-transaction and intra-block duplicate rejection, anchor window with exactly 2,000 retained heights and genesis clamping;
- a 2,000-block model run maintaining `unspent = G − B`.

The independent oracle reports:

```text
PASS independent Gram Phase 2 oracle: 2 inputs, 2 outputs, 16 property notes, 8 negative cases; statement=554 bytes; vectors sha256=0f13c7baf02a0a69370080ece41cea1e0fa5dad75f2ddf379a9f6d8486b2e37f
```

It checks every note/address/commitment/nullifier/path, both output commitments and ciphertext hashes, the 547 statement bytes, transaction encoding and `txid`, initial and finalized state roots, burn/supply, 16 independent property-note cases, and eight adversarial transaction/block cases covering zero fee, fee above maximum, duplicate nullifier and commitment inside a transaction, expiry, bad anchor, wrong chain and a nullifier duplicated across two transactions in a block.

Artifacts:

- [Phase 2 vectors](../spec/vectors/phase2_vectors.json), SHA-256 `1066882aca2bee35133995b4216de52cd56662ddf6900d3f703512098a411a0a`.
- [Independent Python oracle](../spec/reference/verify_vectors.py) and [cross-check runner](../spec/reference/run_crosscheck.sh).
- [Rust test log](../phase2/core-tests.log) and [cross-check log](../phase2/crosscheck.log).
- [Core dependency tree](../phase2/core-dependency-tree.txt).

The vector proof bytes are opaque test data; the state vectors use a test-only `AcceptAll` verifier. These tests establish deterministic protocol-core behaviour and byte agreement, not proof soundness, zero knowledge, encryption, trial scanning or anonymity.

## Paused scope

No Phase 3 wallet/KEM scanning work, no node/mempool/consensus, no backend hash-profile changes and no `r0vm` invocation were performed for this track. The workspace still contains the Phase 1 RISC Zero lab at the root and in `methods`/`relation`; it is not a dependency of the five core crates. Track B must adopt the canonical choices above when integrating a real `ProofVerifier`.
