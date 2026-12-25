# gram-zk-verifier — hardened standalone Tier-T verifier

`gram-zk-verifier` is the node-verifier crate for the approved **Tier-T
research profile**: a RISC Zero v3.2.0 `Succinct` receipt using the default
Poseidon2-over-BabyBear recursion profile. It is a verifier-only port built
directly on `risc0-zkp`, `risc0-circuit-recursion`, and `risc0-binfmt`; it does
not depend on `risc0-zkvm`, `risc0-groth16`, any `ark-*` crate, `rzup`, or `rsa`.

The full profile and audit obligations are in
[`../docs/TIER_T_POSEIDON2_MANIFEST.md`](../docs/TIER_T_POSEIDON2_MANIFEST.md).

## Consensus boundary

```rust
pub fn verify_canonical(
    expected_image_id: [u32; 8],
    canonical_statement: &[u8],
    canonical_proof: &[u8],
) -> Result<(), VerifierError>
```

- `expected_image_id` is the trusted RISC Zero guest image ID as its eight
  digest words.
- `canonical_statement` is hashed **byte-for-byte** as the journal. The crate
  does not parse, trim, prefix or re-frame it, so Track A's finalized
  `gram/v0/statement` bytes can be passed after Track A validates its own tag
  and length. The claim digest is exactly
  `ReceiptClaim::ok(expected_image_id, SHA-256(canonical_statement))`.
- `canonical_proof` is exactly one fixed-width Gram canonical v1 proof. No
  bincode, CBOR, JSON, MessagePack, `ReceiptMetadata`, or caller-selected hash
  suite participates in verification.

`verify_canonical` first strictly decodes the proof, checks the image/statement
claim binding, then verifies the STARK seal, allowed-control-tree membership,
sealed control root and sealed claim digest under compile-time pinned RISC Zero
v3.2.0 parameters.

## Canonical proof v1

Defined in [`src/canonical.rs`](src/canonical.rs). All integers are
little-endian.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | magic, ASCII `GRAMZKP\0` |
| 8 | 1 | format version = `1` |
| 9 | 1 | hash-profile ID = `1` (RISC Zero v3.2.0 Poseidon2/BabyBear) |
| 10 | 4 | seal word count = `55,667` |
| 14 | 222,668 | seal, 55,667 × `u32` |
| 222,682 | 32 | control ID, 8 × `u32` |
| 222,714 | 32 | claim digest, 8 × `u32` |
| 222,746 | 4 | control-inclusion index (`u32`, must be `< 256`) |
| 222,750 | 1 | control-inclusion depth = `8` |
| 222,751 | 256 | eight control-inclusion sibling digests |
| 223,007 | 0 | end; any trailing byte is rejected |

The total is **223,007 bytes**, under the 524,288-byte (512 KiB) decoder
ceiling. The decoder rejects any other total length, seal count, depth, index,
magic, version or profile, any trailing byte, and any oversize input. The
proof carries no journal, image ID, hash-suite string, verifier-parameters
digest, full receipt claim, or metadata. The hash suite and verifier parameters
are fixed by the format version and profile ID.

## Build and test

The checked-in `.cargo/config.toml` caps Cargo at two jobs. On the Windows VM,
use the installed GNU toolchain (the MSVC host has no `link.exe`):

```powershell
cd C:\gram-backend-rnd\gram-zk-verifier
$env:CARGO_BUILD_JOBS = '2'
cargo +stable-x86_64-pc-windows-gnu test --locked --offline -j 2
```

At the follow-up hardening run: **15 passed, 0 failed** (5 unit + 10
integration tests). Evidence: [`evidence/hardened/cargo-test.txt`](evidence/hardened/cargo-test.txt).

The public v3.2.0 CBOR fixtures are decoded only by the test helper
[`tests/support/fixture.rs`](tests/support/fixture.rs). The crate has **no**
CBOR/bincode/JSON/MessagePack codec in its normal dependencies or consensus
path; `ciborium` and serde-derive support are dev-dependencies used solely to
load the two public fixtures. Converted canonical proof artifacts and hashes are under
[`../research/canonical-artifacts`](../research/canonical-artifacts) and
[`evidence/hardened/upstream-parity.txt`](evidence/hardened/upstream-parity.txt).

## Command line

```powershell
$exe = '.\target\debug\gram-zk-verifier.exe'
& $exe profile
& $exe verify '..\research\canonical-artifacts\zkverify-v3.2.0-succinct_16.proof.bin' `
             '..\research\canonical-artifacts\zkverify-v3.2.0-succinct_16.statement.bin' `
             'd4159abd977c0f1f166404b689ebeef76a1d748fb3ddd8ae0fe35e55966fadfa'
```

`profile` prints the pinned format/profile constants. `verify` accepts only
the canonical proof and canonical statement files and exits nonzero on any
rejection.

### Canonical fixture results

Both genuine public RISC Zero v3.2.0 `Succinct` fixtures convert to canonical
proofs of exactly **223,007 bytes** and verify:

| Fixture | Canonical proof bytes | Canonical proof SHA-256 | Upstream bincode equivalent |
|---|---:|---|---:|
| `zkverify-v3.2.0-succinct_16` | 223,007 | `bc2ddbac68a3298ac397aa557337c3834fccead02923cdd462952cce2b76e324` | 223,242 |
| `zkverify-v3.2.0-succinct_22` | 223,007 | `ac03802e9640124c5a8f212f9c797b7bb04bac269cf41670dbbb33b8f6958aaf` | 223,242 |

The unmodified upstream RISC Zero v3.2.0 verifier accepts both source receipts;
the generated canonical proofs verify through `verify_canonical`; claim and
parameter digests match upstream. Evidence:
[`evidence/hardened/upstream-parity.txt`](evidence/hardened/upstream-parity.txt).

## Test coverage

- Both genuine v3.2.0 fixtures convert and verify; wrong image ID, changed
  statement, appended statement byte are rejected by claim binding.
- Raw CBOR fixture bytes are rejected by the canonical decoder.
- Exact wire layout and deterministic re-encoding are asserted at every field.
- **Every byte in the header, control ID, claim digest, inclusion index/depth
  and 256 inclusion siblings (339 bytes) was mutated one at a time and
  rejected.** Thirty-six deterministic mutations spread across the 222,668-byte
  seal (start, end and 32 interior samples) are rejected by the pinned
  STARK/control verification. The seal is cryptographically authenticated;
  exhaustive verification of every bit in 222,668 bytes is not a practical
  unit test.
- Truncation, trailing bytes (one or many), inputs over 512 KiB, wrong magic,
  version, profile, noncanonical seal lengths/depths and out-of-range indices
  are rejected.
- In-memory public field shape changes cannot bypass validation.

## Dependency and cross-platform audit

```powershell
$env:CARGO_BUILD_JOBS = '2'
cargo +stable-x86_64-pc-windows-gnu tree --offline
cargo +stable-x86_64-pc-windows-gnu tree --edges normal,build --offline
foreach ($p in 'risc0-groth16','ark-bn254','ark-ec','rsa','rzup','risc0-zkvm') {
    cargo +stable-x86_64-pc-windows-gnu tree -i $p --offline
}
```

See [`evidence/hardened/audit-summary.txt`](evidence/hardened/audit-summary.txt)
and `evidence/hardened/tree-in-*.txt` for captured results. `risc0-zkvm-platform`
is target-gated: its `export-syscalls` feature is enabled only by
`cfg(all(windows, target_env = "gnu"))` because it is only needed to resolve
the host stub when linking MinGW COFF objects. The Linux target enables no such
feature. Linux cross-check evidence (Cargo target check of the package and its
tests, not a Linux runtime test):
[`evidence/hardened/linux-target-check.txt`](evidence/hardened/linux-target-check.txt).

`cargo tree` does not accept `-j`; it compiles nothing and `CARGO_BUILD_JOBS=2`
was set for every Cargo command in the workspace.

## Limits

- The verified fixtures are public RISC Zero v3.2.0 test-guest receipts, not a
  Gram guest proof. No `r0vm` proving was run and no Gram proof exists yet.
- This is **Tier-T research only**. Tier-M's ≥384-bit state gate and proof,
  ZK, QROM and audit obligations are unresolved.
- The CBOR fixture conversion is outside the production crate. Production
  decoding is the fixed canonical v1 codec only.
- This is unaudited engineering material; no production timing or formal
  security claim is made.
