# Gram — Stage 0 / Phase 1 / Phase 2 / Phase 3 Track A research workspace

**Status: Phase 1 backend admission failed. Phase 3 Track A wallet, PQ encryption and trial scanning are implemented on branch `phase3-wallet`, paused for review. Phase 4+ has not started.**

- [Frozen Stage 0 specification, Revision 3](docs/GRAM_STAGE_0_REV3.md)
- [Phase 1 admission report and decision](docs/PHASE1_ADMISSION_REPORT.md)
- [Machine-readable Phase 1 manifest](phase1/manifest.json)
- [Hash-profile audit](docs/PHASE1_HASH_PROFILE_AUDIT.md)
- [Dependency-graph audit](docs/PHASE1_DEPENDENCY_AUDIT.md)
- [Phase 2 Track A core report and ProofVerifier contract](docs/PHASE2_CORE_REPORT.md)
- [Independent reference oracle](spec/reference/verify_vectors.py)
- [Deterministic Phase 2 vectors](spec/vectors/phase2_vectors.json)
- [Phase 3 wallet and FIPS KAT report](docs/PHASE3_WALLET_REPORT.md)
- [Official FIPS KAT subset](spec/kats/phase3_official_kats.json)

The relation lab is evidence only. The reviewed RISC Zero candidate does not support the approved SHA-256 proof profile and still compiles Groth16/BN254 dependencies, so the backend is not admitted. The Phase 2 core crates are backend-free and are tested against a separate Python reference oracle.

No testnet or mainnet security claim is made.
