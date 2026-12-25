# Public RISC Zero v3.2.0 receipt vectors

These two CBOR files are unmodified copies of public RISC Zero v3.2.0 test
vectors from the Apache-2.0 licensed `zkVerify/risc0-verifier` repository:

- Repository: <https://github.com/zkVerify/risc0-verifier>
- Pinned commit: `b751a861093986e9b437f4b7487cc868b24084a0` (2026-12-21)
- Source directory: `resources/receipts/3.2.0-3.2.0/`
- Case descriptors: `resources/cases/prover_3.2.0/vm_3.2.0/`
- License: Apache-2.0 (see the upstream `LICENSE-APACHE2`)

| Local file | Upstream file | Bytes | SHA-256 |
|---|---|---:|---|
| `zkverify-3.2.0-succinct_16.cbor` | `succinct_16.bin` | 278,927 | `6b9e96b5e644e27d48114aa2369e681ff6fa22b4eff40298be03db29f24a0e61` |
| `zkverify-3.2.0-succinct_22.cbor` | `succinct_22.bin` | 278,925 | `7e783e093e90300e16e638ced3e698f3f6a1c6957f7a8722f82d693b307ad545` |

The upstream case descriptors give the same 8-word image ID / verification key
for both cases:

```text
[3180991956, 521108631, 3053741078, 4159630217,
 2406751594, 2933448115, 1432281871, 4205670294]
```

Little-endian bytes (the image ID accepted by `gram-zk-verifier`):

```text
d4159abd977c0f1f166404b689ebeef76a1d748fb3ddd8ae0fe35e55966fadfa
```

Expected journals, from the upstream descriptors:

- `succinct_16`: `3f 40 00 00 00 00 00 00`
- `succinct_22`: `27 00 3c 00 00 00 00 00`

These are upstream RISC Zero test vectors, **not** Gram guest proofs and not
evidence that the Gram relation was proven. They exercise the same pinned
RISC Zero v3.2.0 `InnerReceipt::Succinct`, Poseidon2 recursion circuit, and
default verifier parameters that a Gram receipt must use.

## Test-only decoding and canonical conversion

These CBOR files are read only by `tests/support/fixture.rs`; `ciborium` is a
dev-dependency and no CBOR reader is compiled into the production verifier.
The test helper extracts only the proof material, checks the fixture's
`hashfn` and pinned verifier-parameters digest, binds the claim digest to the
trusted image ID and journal bytes, and encodes the fixed-width Gram canonical
v1 proof. Both convert to exactly **223,007 bytes**:

| Fixture | Canonical proof SHA-256 |
|---|---|
| `succinct_16` | `bc2ddbac68a3298ac397aa557337c3834fccead02923cdd462952cce2b76e324` |
| `succinct_22` | `ac03802e9640124c5a8f212f9c797b7bb04bac269cf41670dbbb33b8f6958aaf` |

Generated canonical proof and statement files are under
`research/canonical-artifacts/` at the R&D workspace root.
