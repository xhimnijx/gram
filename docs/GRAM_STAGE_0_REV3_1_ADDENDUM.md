# Stage 0 Revision 3.1 Addendum — Tier-T Backend and Poseidon2 Profile

**Status:** Final Track B hand-off addendum for merge; pending Track A's final
statement/empty-leaf constants and the Cryptographer's Audit Pack review.  
**Date:** 2026-12-25  
**Base document:** [[docs/GRAM_STAGE_0_REV3|Stage 0 Revision 3]]  
**Normative profile manifest:** [[docs/TIER_T_POSEIDON2_MANIFEST|Tier-T Poseidon2 Manifest]]

## 1. Purpose and effect

This addendum records the backend and hash-profile decisions taken after the
Phase 1 admission stop. It does not rewrite the base specification or silently
raise any security claim. Where this addendum and the base document differ on
the empirical proof backend, this addendum controls.

The accepted backend is a pure-STARK RISC Zero v3.2.0 **succinct** receipt
using the default Poseidon2-over-BabyBear recursion profile. The accepted
proof wire grammar is Gram's fixed-width canonical v1 proof, not an upstream
`Receipt` serialization.

## 2. Decision record

1. **Classical-crypto build blocker — resolved.** The node verifier is the
   direct standalone `gram-zk-verifier` crate. Its normal/build graph contains
   none of `risc0-groth16`, `ark-*`, `rsa`, `rzup`, or `risc0-zkvm` and no
   proving/C++ circuit crates. The vendored-patch alternative is rejected and
   not part of the node design.
2. **SHA-256 composite receipts (Option A) — rejected.** RISC Zero v3.2.0
   segment proving and verification are Poseidon2-only; there is no supported
   SHA-256 composite. The actual four-segment `po2=20` public composite is
   1,125,600 bytes in bincode (already over 1 MiB), five such segments project
   to ~1.407 MB, and composites omit the recursion random-masking layer. It
   cannot supply a privacy or size solution.
3. **Poseidon2 succinct receipts (Option B) — accepted strictly as the
   Tier-T research profile.** The profile and every relevant object are fixed
   in [[docs/TIER_T_POSEIDON2_MANIFEST|the manifest]]: 247.255-bit candidate
   digest/capacity, about 2^82.42 BHT quantum collision ceiling and 2^123.63
   classical, with all open algebraic/ZK/QROM/audit questions recorded.
4. **Tier-M — not satisfied.** The ≥384-bit collision-relevant state gate and
   the independent proof, simulator, extraction, KEM-anonymity and audit gates
   remain unresolved mainnet blockers. No Tier-M production claim is allowed.

## 3. Normative verifier boundary

Consensus verification calls:

```text
verify_canonical(expected_image_id: [u32; 8],
                 canonical_statement: &[u8],
                 canonical_proof: &[u8]) -> Result<(), VerifierError>
```

The proof bytes MUST be exactly one **223,007-byte** canonical v1 proof:
magic `GRAMZKP\0`, format version 1, hash-profile ID 1, 55,667 seal words,
control ID, successful-claim SHA-256 digest, fixed-depth-8 control-inclusion
path. The verifier rejects any other total length, profile, hash suite,
unauthenticated metadata, noncanonical length, depth or index, and every
trailing byte. `bincode`, CBOR, JSON, MessagePack, `ReceiptMetadata`, and
upstream receipt envelopes MUST NOT be accepted on the consensus path; the
upstream fixture readers are test-only.

The verifier MUST use a compile-time pinned image ID and the caller's complete
canonical statement bytes. It binds:

- `Halted(0)` claim digest
  `ReceiptClaim::ok(image_id, SHA-256(canonical_statement))`;
- the STARK-authenticated claim digest to that value;
- the sealed control ID to the fixed-depth allowed-control tree and
  `ALLOWED_CONTROL_ROOT`;
- the recursion circuit/output control root and proof-system identifiers to
  the pinned v3.2.0 constants in the manifest.

Track A owns the final `gram/v0/statement` tag/length layout and
`gram/v0/empty-leaf` guest constant. The verifier hashes the statement slice
it is given without parsing it; Track A MUST validate its framing before
calling the adapter. No statement tag, length, empty-leaf constant or guest
relation change is invented here.

## 4. Accepted Tier-T profile summary

| Item | Accepted value |
|---|---|
| Backend | RISC Zero v3.2.0, commit `31f6d18c3aac6032f2d1730f9886af3c2724ad6d` |
| Receipt kind | `.Succinct` only, fixed `RECURSION_PO2=18` |
| Proof transcript hash | Poseidon2 over BabyBear, width 24, rate 16, capacity/output 8 |
| Control root | `361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775` |
| Claim / journal / parameter fingerprint | SHA-256 (not Poseidon2); parameter fingerprint `d6f799…d5c2` |
| Digest/capacity accounting | 247.255 bits; ~2^82.42 BHT quantum generic ceiling; ~2^123.63 classical |
| Canonical proof size | exactly 223,007 bytes |
| Measured equivalent upstream receipt | 223,242 bytes (public v3.2.0 fixture) |
| Eight full transactions | about 1.817 MB decimal / 1.733 MiB canonical; comfortably below 8 MiB |
| Security tier | **Tier-T research only** |

The full 24-object inventory, parameters, control-root derivation and
security caveats are in [[docs/TIER_T_POSEIDON2_MANIFEST|the manifest]].

## 5. Block-budget statement

Using the Stage 0 non-proof overhead of 4,109 bytes per transaction and the
measured 223,242-byte succinct receipt:

```text
8 x (223,242 + 4,109) = 1,818,808 bytes = 1.735 MiB (1.819 MB decimal)
```

The planning shorthand "~1.82" is a decimal-MB figure, not 1.82 MiB; in binary
units it is about 1.73 MiB. With the actual canonical 223,007-byte proof it is
1,816,928 bytes (1.733 MiB). Either is comfortably within the 8 MiB block cap,
leaving over 6.2 MiB. The 8 MiB hard cap and eight-transaction count cap remain
in force; no cap is increased.

## 6. Mandatory Tier-T limitations and merge gates

The following remain true until explicitly superseded by a new accepted
profile:

- This is valueless research/testnet-only material. No mainnet, production,
  achieved anonymity, non-malleability or post-quantum 128-bit claim is made.
- The proof transcript has only ~82.42 bits of generic quantum collision
  ceiling on a 247.255-bit candidate capacity; the exact algebraic security
  and a formal ZK/QROM/FS analysis are open.
- The exact Poseidon2 constants lack an in-tree reproducible generator and
  have no independent audit in this pass.
- A real Gram-guest proof has not yet been produced on a sufficient-RAM
  native host; the public v3.2.0 tests validate verifier completeness/profile
  binding, not the Gram relation.
- Before merge, Track A MUST supply the final `gram/v0/statement` bytes/tag,
  statement length/framing rule and `gram/v0/empty-leaf` guest constant, and
  re-run the canonical adapter against Track A's real statement bytes and
  image ID.
- Any backend, hash, circuit, control root, control ID, proof-system, profile
  ID, wire-format or statement-domain change is a hard fork requiring a new
  manifest.

## 7. Supporting evidence

- [[docs/TIER_T_POSEIDON2_MANIFEST|Tier-T Poseidon2 Manifest]]
- `gram-zk-verifier/README.md`
- `research/optionA.md` (SHA-256 composite rejection and measured size)
- `research/optionB.md` (full source audit and Tier-M alternatives scan)
- `research/patch-route.md` (rejected vendored-patch fallback)
- `BLOCKER_REPORT.md` (Phase 1 blocker resolution record)

**Track B status:** hardening complete; paused for Track A hand-off of the
final statement/empty-leaf constants. Do not integrate a speculative
`gram/v0/statement` layout in the meantime.
