# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using this repository's GitHub **Security Advisories → Report a vulnerability** (Private Vulnerability Reporting). Do **not** open a public issue, discussion, or pull request containing exploit details, private keys, or live secret material.

Include the affected crate/file and commit, a minimal reproduction or test, the impact, and any prerequisites. If GitHub private reporting is unavailable, contact a repository maintainer through a private channel before disclosing publicly.

## Supported research scope

The active `pool_v1` review scope is:

- `gram-circuit-v1`
- `gram-pow`
- `gram-storage`
- `gram-mempool`
- `core/gram-wallet`
- frozen supporting boundaries: `relation`, `methods`, `gram-zk-verifier`, and the pinned guest image

`gram-node`, `gram-net`, `gram-consensus`, `gram-cli`, and the legacy `core/gram-note`, `core/gram-tx`, and `core/gram-state` APIs are archived v0/pending migration and are not currently production-supported surfaces. A report against frozen code is still welcome; do not change frozen files as part of a fix proposal without coordination.

## Known limitations and assumptions

- **Pre-testnet only.** There is no live mainnet, no premine, and no independent human security audit. Do not custody real funds.
- **STARK soundness is parameter- and premise-specific.** The current `p3-security` figures are a 105-bit conjectured bound, 79-bit proven LDR, and 53-bit proven UDR. SHA-512 outer FRI targets roughly 170-bit BHT quantum collision resistance; the Poseidon1 372-bit digest targets roughly 124-bit BHT. These estimates do not imply a single overall security level.
- **Trusted implementations and setup assumptions still matter.** `#![forbid(unsafe_code)]` is enforced on the active pure-Rust crates but dependencies can contain unsafe code and arithmetic/hash implementations are not formally verified.
- **Wallet assumptions.** ML-KEM-1024 and AES-256-GCM provide note confidentiality and view-tag filtering; their security assumes correct key generation, fresh OS randomness, password strength, and no endpoint compromise. Mnemonic/password KDF minima and encrypted snapshots are implemented in the wallet, but no hardware-wallet or external key-management claim is made.
- **Hiding and metadata.** The circuit/verifier proof is hiding and ciphertext sizes are padded, but timing, network traffic, chain timing, view-tag access patterns, and amount/change patterns can leak metadata. A 1-byte view tag is only a fast filter, not authentication; AEAD and commitment checks remain required.
- **Proof bounds and resources.** Proofs are bounded to 512 KiB; proving is memory/CPU intensive. DoS controls in the mempool and template builder are finite-rate protections, not a guarantee against resource exhaustion.
- **Migration gaps.** Legacy v0 CLI/node/net/consensus APIs are not yet migrated to `pool_v1` (planned V1-5/V1-6); do not run or expose them as a live service.
- **No production guarantees.** No availability, finality, audit, side-channel, or mainnet deployment guarantee is made. Disclosed residual issues in phase reports take precedence over general claims here.

## Disclosure discipline

Please give maintainers an opportunity to reproduce and remediate privately before public disclosure. Never include GitHub tokens, PATs, SSH private keys, wallet seed phrases, or passwords in an issue, pull request, log, or commit.
