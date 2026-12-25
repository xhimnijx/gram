# Gram Phase 1 — Backend Admission & Relation Lab report

**Date:** 2026-12-25. **Decision:** **NOT ADMITTED — stop before Phase 2.** This report is the Phase 1 exit record. It does not authorise Phase 2, a testnet, or any mainnet claim.

The frozen normative target is [Stage 0 Revision 3](GRAM_STAGE_0_REV3.md), SHA-256 `f6de7622e5bdeef1a2f641bd8e4c1d45b27f3e80a95be9bec2ec7dc3faf0dd11`. The machine-readable admission manifest is [phase1/manifest.json](../phase1/manifest.json).

## 1. Admission checks

| Check | Result | Evidence |
|---|---|---|
| Reproducible candidate pin, toolchain and guest image ID | **Captured** | RISC Zero `v3.2.0`, commit `31f6d18c3aac6032f2d1730f9886af3c2724ad6d`; Rust 1.97.0; `r0vm` 3.2.0. Guest image ID and ELF hash are in the manifest. |
| Accepted hash profile | **FAIL** | Prover rejects SHA-256; only Poseidon2 is supported for succinct proving. The observed Poseidon2 lab profile is not reviewed or accepted by Gram. |
| Zero Groth16/EC/DLP dependencies in the build graph | **FAIL** | `risc0-groth16`, `ark-groth16`, `ark-bn254`, `ark-ec` and `ark-snark` remain resolved and compiled even with `prove` removed. `rsa` also appears through `rzup`. |
| Succinct-only receipt verification and no dev-mode fake | **Implemented** | Host wrapper accepts only `InnerReceipt::Succinct`; `disable-dev-mode` is a compiled feature. The local C++ prover was removed; proving uses prebuilt `r0vm` over IPC. |
| Deterministic guest relation and adversarial tests | **PASS** | `selftest=ok`; public statement 554 bytes, fixed public witness 8,632 bytes. See [selftest.txt](../phase1/artifacts/selftest.txt). |
| Real-vs-dummy RISC-V cycle comparison | **PASS for valid cases** | Two real inputs and one real plus one dummy input both execute **4,317,356 guard cycles in 5 segments**, identical. Two dummy inputs with a positive fee are not a valid transaction under the frozen rule; they are covered as a negative conservation test. |
| One real succinct proof smoke test | **FAILED — VM OOM** | The single allowed attempt was killed by the guest kernel after 12 min 48.59 s. `r0vm` anonymous RSS was 7,902,984 kB at kill in a 7.8 GiB, no-swap VM. No receipt, verification time or proof size was produced. Not retried. |
| Native consumer-CPU proof/verification benchmark | **NOT RUN** | No bare-metal Linux host was available. TCG timings must not be used as the Section 4.3 baseline. A native benchmark script is supplied. |

## 2. Hash-profile finding

`ProverOpts::succinct().with_hashfn("sha-256")` returns:

```text
provided `ProverOpts` has unsupported `hashfn` value of "sha-256";
supported `hashfn` values are: "poseidon2".
```

The verifier source registers SHA-256, Poseidon2 and BLAKE2b suites, but that does not make SHA-256 receipt generation available. The recursion prover also restricts itself to Poseidon2. The installed `r0vm --help` lists SHA-256, but the live IPC probe confirmed the library rejects it. Full reasoning is in [PHASE1_HASH_PROFILE_AUDIT.md](PHASE1_HASH_PROFILE_AUDIT.md).

The only observed lab profile is Poseidon2 over BabyBear, with a 256-storage-bit/eight-field-element digest and roughly 248 bits of candidate capacity. This is neither the approved SHA-256 target nor a Tier-M profile. The lab used it only to gather relation and execution evidence. It is **not accepted**.

## 3. Dependency audit

The final host uses `risc0-zkvm = { default-features = false, features = ["client", "disable-dev-mode"] }`, no `prove`. This removes the local C++ circuit prover compilation and uses `ExternalProver` through prebuilt `r0vm`.

It does **not** remove the classical Rust crates. `risc0-zkvm` declares `risc0-groth16` unconditionally. The closure reaches `ark-groth16`, `ark-bn254`, `ark-ec` and `ark-snark`. `rsa` is reached through `rzup` and build/client tooling, not the note relation. Exact `cargo tree -i` paths and the locked graph are in [PHASE1_DEPENDENCY_AUDIT.md](PHASE1_DEPENDENCY_AUDIT.md), [cargo-tree-audit.txt](../phase1/cargo-tree-audit.txt) and [dependency-audit.json](../phase1/dependency-audit.json).

The code-level runtime restriction is real but does not satisfy a build-graph prohibition: only a succinct receipt is accepted, composite/fake/Groth16 receipts are rejected, and no Groth16 path is requested. A minimal verifier using only `risc0-zkp`/`risc0-binfmt` has not been built or reviewed; no claim is made that it avoids the unconditional edge without a fork.

## 4. Relation laboratory

The workspace implements only the Phase 1 public-witness relation: hidden-address opening from `sk_spend`, `nk` and `h_ek`; SHA-512 note/address hashing; HMAC-SHA-512 nullifiers; a fixed depth-32 path computed from `H_leaf(g‖C)`; exact integer conservation; the positive-fee rule; and the value-zero dummy predicate without a dummy flag.

The test checks prove the positive-dummy bypass is rejected, mixed value/output spending fails, fee bounds enforce `1..=2^32−1`, an all-dummy transaction with a positive fee fails conservation, duplicate nullifiers and duplicate output commitments are rejected by the node-level check, and a mutated Merkle path fails. The witness and statement formats are lab-specific; the synthetic `g`, deterministic public secrets/salts and opaque 1,852-byte ciphertext placeholders are not wallet or genesis vectors.

The dummy test does not implement ML-KEM-1024, AES-256-GCM, trial scanning or note recovery. Those remain later work. This lab therefore gives no evidence for receiver anonymity or valid dummy ciphertexts beyond the commitment-binding test placeholder.

## 5. Cycle and proof evidence

Executor mode through prebuilt `r0vm` produced:

```text
real:  4,317,356 guard cycles, 5 segments
dummy: 4,317,356 guard cycles, 5 segments
equal: true
```

This is evidence that the compiled guest did not skip the 32-level path for the valid mixed case. A two-dummy positive-fee transaction cannot pass conservation and is tested as an invalid case. No statistical or timing distribution claim is made from these deterministic vectors.

The single permitted real succinct proof was run as:

```text
RISC0_PROVER=ipc RISC0_EXECUTOR=ipc RISC0_DEV_MODE=0 \
  timeout -k 15 900 /usr/bin/time -v \
  ./target/release/gram-phase1 prove real poseidon2
```

It ended after 12:48.59 with the host seeing `prove: rx len failed: failed to fill whole buffer`. The kernel OOM log records `Out of memory: Killed process r0vm`, anonymous RSS 7,902,984 kB, virtual size 9,163,044 kB. Thus the failure is an emulated-VM resource limit, not a rejected proof or a negative cryptographic result. The attempt was not retried. See [smoke-proof-kernel-oom.txt](../phase1/smoke-proof-kernel-oom.txt).

## 6. Environment and reproducibility

The VM was Debian 13 under QEMU TCG with 6 virtual CPUs, 7.8 GiB RAM and no swap, running on an i7-1185G7 with four physical cores and 16 GiB host RAM. This is adequate for deterministic execution and compilation but not a consumer-CPU benchmark baseline and not sufficient for the proof's memory footprint. The host C++ prover build was stopped as directed; all successful evidence uses the prebuilt `r0vm`/IPC path.

On a native supported Linux host with adequate RAM, from the repository root:

```text
scripts/benchmark-native.sh
```

The script builds the IPC host, runs self-tests and cycle checks, then measures real and dummy succinct proofs with GNU `time`. It is a template for the missing Tier-T performance measurement, not evidence that the hash or dependency gates pass.

## 7. Phase 2 disposition

Phase 2 is **not authorised**. The hash-profile gate and the zero-classical-dependency gate both fail for the reviewed RISC Zero stack. A human decision is required before further work: obtain an upstream-supported pure SHA-256/inventory profile, accept and review an explicit mixed Poseidon2 profile, or change backend; and resolve the unconditional Groth16/BN254 build dependency through a reviewed upstream feature or fork. In addition, native proof verification, proof size, scanning cost and real consumer timings were not obtained. No Phase 2 state machine, networking, wallet or consensus code was written.
