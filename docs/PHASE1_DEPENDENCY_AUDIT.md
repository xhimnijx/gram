# Phase 1 dependency-graph audit — RISC Zero v3.2.0 candidate

**Date:** 2026-12-25. **Status:** FAIL for the frozen “zero Groth16/EC/DLP dependencies in the build graph” gate.

## Scope and method

This audit covers the host proof/verification workspace in `Cargo.toml` and the locked package graph in `Cargo.lock`. The guest target is a separate RISC-V compile. The audit does not infer runtime behaviour from a crate name; it records three distinct facts:

1. which packages Cargo resolves and compiles for the host lab;
2. which upstream dependency edges pull them in;
3. which proof mode the lab actually invokes.

## Exact upstream pin and packages

- Upstream tag: `v3.2.0`
- Upstream commit: `31f6d18c3aac6032f2d1730f9886af3c2724ad6d`
- Final IPC-lab lockfile SHA-256: `ccfd3daf09af669bde823c55717c36c75c0bb32d9a182c575c1bdc7e8fcd804d`
- `risc0-zkvm` 3.2.0
- `risc0-groth16` 3.0.7
- `ark-groth16` 0.5.0
- `ark-bn254` 0.5.0
- `ark-ec` 0.5.0
- Other resolved Arkworks packages: `ark-crypto-primitives` 0.5.1, `ark-ff` 0.5.0, `ark-poly` 0.5.0, `ark-r1cs-std` 0.5.0, `ark-relations` 0.5.1, `ark-snark` 0.5.1, `ark-std` 0.5.0.

## Failing dependency edges

Upstream `risc0/zkvm/Cargo.toml` lists `risc0-groth16` as an unconditional dependency (line 53). The final host uses `default-features = false` and features `client` plus `disable-dev-mode`, with no `prove`. `risc0-groth16` is still resolved and compiled; the local C++ circuit crates are not compiled after this change. The initial `prove` build also enabled `risc0-groth16/prove` and `std`; that path was stopped and is not part of the final lab manifest. The remote `r0vm` process is the prebuilt 3.2.0 binary.

Observed from the built workspace:

```text
$ cargo tree -i risc0-groth16
risc0-groth16 v3.0.7
└── risc0-zkvm v3.2.0
    └── gram-phase1 v0.1.0 (/home/gram/gram)

$ cargo tree -i ark-bn254
ark-bn254 v0.5.0
└── risc0-groth16 v3.0.7
    └── risc0-zkvm v3.2.0
        └── gram-phase1 v0.1.0 (/home/gram/gram)
```

The build log also compiles `ark-groth16`, `ark-bn254`, `ark-ec` and `risc0-groth16`. They are not merely optional lockfile entries.

`rsa` 0.9.10 is pulled through `rzup` 0.6.1, via `risc0-build` and `risc0-zkvm`'s client tooling. Its path is toolchain/build plumbing, not note verification. It remains a classical algorithm crate in the build graph, which is another reason the frozen “zero” wording is false for this stack.

## What this does and does not establish

- **Established:** the frozen host build graph contains a Groth16 implementation and BN254 elliptic-curve packages. The “zero dependency” admission test fails.
- **Established:** Gram's lab source does not invoke a Groth16 receipt mode; it calls `ProverOpts::succinct()` with Poseidon2. Its verifier wrapper rejects anything other than `InnerReceipt::Succinct`, and `disable-dev-mode` is compiled in. The resulting accepted proof object is a STARK receipt.
- **Not established by this audit:** that no host-only EC helper is reachable from the selected succinct code path. The build graph already violates the stricter frozen requirement, so a negative reachability claim is not needed and would not repair it.
- **Not established:** that removing the Groth16 feature would be sufficient. The dependency is unconditional. A source change to the upstream crate would be a fork and would need its own review and manifest.

## Required disposition

Do not mark backend admission passed. To make the host build conform, Gram needs an upstream-supported feature-gated build (or an independently reviewed minimal proving/verifying fork) proven to remove `risc0-groth16` and the Arkworks BN254 code, plus a fresh manifest. Merely not selecting `ReceiptKind::Groth16` is not enough for a zero-dependency gate. The relation-lab proof may still be run to gather evidence, but it does not authorise Phase 2.

## Reproducing

From the Linux workspace with Cargo and RISC Zero 3.2.0 installed:

```text
cargo tree -i risc0-groth16
cargo tree -i ark-bn254
sha256sum Cargo.lock
```

No real-value or mainnet conclusion follows from using the candidate proof stack in this lab.
