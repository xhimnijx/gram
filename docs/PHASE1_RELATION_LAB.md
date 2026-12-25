# Phase 1 relation laboratory

**Scope.** This is a proof-of-concept implementation of the Revision 3 note-spend relation for public Phase 1 test witnesses. It is not Phase 2 state, not a node, not a wallet, not an encryption implementation and not production code.

## What is implemented

The Rust workspace contains:

- `relation`: canonical witness encoding, SHA-512/SHA-HMAC note and address formulas, depth-32 Merkle path computation, nullifier derivation, exact `u128` conservation, the value-zero dummy predicate and node-level uniqueness checks.
- `methods/guest`: a RISC Zero guest that reads one witness, calls the relation evaluator and commits the canonical public statement.
- `src/main.rs`: deterministic public test-vector generation, host proving and verification, a SHA-256-profile probe, self-tests and artifact/report output.

The guest relation includes both inputs in every path computation. The dummy bypass is determined only by the canonical `value==0` predicate. It is not a separately supplied flag. The predicate is combined with bitwise OR and fed through `black_box` after both roots have been computed; the Phase 1 run compares RISC-V cycle counts for a real and dummy input.

## What is deliberately not implemented

- ML-KEM-1024 encapsulation/decapsulation, AES-256-GCM, trial scanning, or real note ciphertexts. A fixed 1,852-byte opaque `ct` placeholder is committed through `Hct`; it is not a valid wallet ciphertext. Testing ciphertext formats and anonymity is later work.
- A conforming genesis. `g` is a fixed synthetic domain-separated laboratory value. It is not claimed as a Stage 0 chain-ID vector.
- A node state machine, tree store, spent set, cumulative block overlays, mempool, consensus, wallets, view keys or finality.
- Production randomness. All secrets, salts and ciphertext placeholders are public deterministic test-vector bytes. They are not generated with a CSPRNG and prove nothing about distribution or fresh-dummy privacy.

The Phase 1 relation therefore tests ownership proof, hidden address/commitment relations, value conservation, nullifier derivation, the unconditional Merkle work and the dummy soundness rule. It does not clear the encryption, anonymity or systems admission gates.

## Commands inside the Linux proof host

The host toolchain is pinned to Rust 1.97.0, `risc0-zkvm` 3.2.0, `cargo-risczero` 3.2.0 and `r0vm` 3.2.0. From the workspace:

```text
cargo build --release
./target/release/gram-phase1 selftest
./target/release/gram-phase1 hashprobe real
./target/release/gram-phase1 prove real poseidon2
./target/release/gram-phase1 prove dummy poseidon2
```

The proof run uses the unaccepted Poseidon2 candidate profile. It is research evidence, not an approved hash profile. Proof bytes, journals, cycle counts and reports are written under `artifacts/`.

## Negative coverage in `selftest`

- output value increased by one: conservation rejected;
- positive dummy value with a non-member root: rejected;
- fee zero and fee above `2^32-1`: rejected;
- a changed real Merkle path: rejected;
- both inputs dummy with a positive fee: no conservation witness, rejected;
- duplicate input note/nullifier: accepted by the guest relation but rejected by the node uniqueness check;
- equal output commitments: accepted by the guest relation but rejected by the node uniqueness check;
- statement layout position and version are asserted independently against the frozen field order.

The last two are intentionally node checks. The Phase 1 shell is not a node, so this test demonstrates the boundary rather than implementing the full cumulative block overlay.

## Evidence files

The final benchmark/environment report is generated separately by the Phase 1 admission report. The public witness, statement, cycle-count and report artifacts are copied from the Linux run into `phase1/`.
