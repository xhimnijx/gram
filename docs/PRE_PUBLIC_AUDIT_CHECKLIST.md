# Pre-Public Audit & Readiness Checklist (`pool_v1`)

> **Scope:** Read-only dependency, consensus-boundary, and packaging audit performed ahead of independent Audit 1 and mainnet launch (target `2027-01-16`). Zero frozen files in `scripts/frozen_hashes.sha256` and zero `Cargo.lock` entries were modified during this audit.

---

## 1. Plonky3 (`p3-*`) Dependency Audit vs. `CVE-2026-46654`

### Verified Lockfile State (`Cargo.lock`)
All **19** Plonky3 crates pinned in `Cargo.lock` are at version **`0.8.0`**:

| Crate | Pinned Version |
| --- | --- |
| `p3-air`, `p3-challenger`, `p3-commit`, `p3-dft`, `p3-field`, `p3-fri`, `p3-keccak`, `p3-koala-bear`, `p3-matrix`, `p3-maybe-rayon`, `p3-mds`, `p3-merkle-tree`, `p3-monty-31`, `p3-poseidon1`, `p3-poseidon2`, `p3-security`, `p3-symmetric`, `p3-uni-stark`, `p3-util` | **`0.8.0`** |

### Assessment Against `CVE-2026-46654` (Fiat-Shamir Binding in `p3-challenger`)
- **Affected upstream versions:** Plonky3 releases prior to `0.4.3` / `0.5.3` (specifically transcript malleability in `MultiField32Challenger`).
- **Version floor status:** **PASS — NOT AFFECTED.** Every `p3-*` crate in `Cargo.lock` is pinned at **`0.8.0`**, strictly above the `0.4.3` / `0.5.3` remediation releases.
- **Architectural defense-in-depth (`gram-circuit-v1/src/hash.rs` & `src/api.rs`):**
  - `gram-circuit-v1` does **not** use `MultiField32Challenger`. Its production Fiat-Shamir sponge is `SpendChallenger = SerializingChallenger32<KoalaBear, HashChallenger<u8, Sha512Hash, 64>>` backed by full 64-byte SHA-512 with explicit domain separation (`DOMAIN_CHALLENGER = b"gram/pool-v1/challenger/sha512"`, `DOMAIN_STATEMENT = b"gram/pool-v1/statement"`).
  - Before invoking `p3_uni_stark::{prove, verify}`, `fresh_config(&statement_bytes)` explicitly absorbs the canonical 345-byte `StatementV1` encoding into the challenger sponge alongside all 88 public values.
- **Action required:** None before Audit 1; keep `Cargo.lock` frozen and monitor upstream `p3-*` advisories prior to mainnet genesis.

---

## 2. Tracked Defect `[R3-MEDIUM-1]` Status & Blast Radius

- **Summary:** Saturated-window local reorg freeze in `gram-net` `HeaderChain` (`hydrate_chain_from_host` previously fell back to a full canonical header scan on saturated 250,000-header windows and triggered `StoreFull`).
- **Status:** **CLOSED** in Phase V1-7a commit `b75f96203621e85686de475a7babca07e8f3227a` (documented in [`docs/PHASE_V1_6_REPORT.md`](PHASE_V1_6_REPORT.md)).
- **Fix Verified in Code (`gram-net/src/node.rs`):** `hydrate_chain_from_host` captures the in-memory chain's sparse locator at entry and uses it for the initial bounded `canonical_headers_after_locator` lookup so reorgs attach directly at the common canonical ancestor without scanning from genesis.
- **Regression Coverage:** `gram-net/tests/v17_r3_medium1_saturated_reorg.rs::saturated_window_reorg_hydrates_from_initial_locator_without_full_scan`.
- **Residual Blast Radius:** Local reorgs within the 250,000-header window (~347 days at 120-second target block spacing) resolve cleanly. A hypothetical reorg deeper than 250,000 headers falls back to bounded initial header sync by design.

---

## 3. RPC Request-Body Budgets (`public_rpc` vs. Frozen `gram-rpc`)

A careful cross-check of the two HTTP JSON-RPC layers clarifies how real transactions and worst-case consensus transactions interact with body limits and RAII budgets:

| Layer | File | Regular Method Cap | `sendrawtransaction` Cap | Global RAII Budget |
| --- | --- | --- | --- | --- |
| **V1-7a Public Wallet Gateway** | `gram-cli-v1/src/public_rpc.rs` (non-frozen) | `PUBLIC_MAX_BODY_BYTES = 512 KiB` (`524,288` B) | `PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES = 2 MiB + 64 KiB` (`2,162,688` B) via 8 KiB method-sniff prefix (`500 ms` grace) | Bounded worker pool (`32` default / `256` max) + accept queue (`256` default); **no** 512 KiB global RAII cap |
| **Internal Operator Node RPC** | `gram-rpc/src/config.rs` & `gram-rpc/src/http.rs` (**FROZEN**) | `DEFAULT_HTTP_BODY_BYTES = 64 KiB` (`65,536` B) | `HARD_MAX_SEND_RAW_TRANSACTION_BYTES = 1 MiB` (`1,048,576` B; cannot be raised by config) | `LARGE_BODY_GLOBAL_BUDGET = 32 MiB` (`33,554,432` B) RAII permit across concurrent requests `> 64 KiB`; `PRE_METHOD_BODY_LIMIT = 1 MiB`; `submitblock` ceiling `16 MiB` |

### Findings & Blast Radius
1. **Real Production Transactions — PASS (Comfortable Headroom):**
   - A real `pool_v1` spend transaction carries a `~322–329 KiB` Plonky3 `ProofV1`, `345 B` `StatementV1`, and `2 x 1,852 B` `CT_V1` ciphertexts (`~327–334 KiB` raw binary -> **`~655–670 KiB` hex-encoded JSON**).
   - It passes `public_rpc` cleanly via the `2 MiB + 64 KiB` `sendrawtransaction` carve-out (not capped by `PUBLIC_MAX_BODY_BYTES = 512 KiB`).
   - It passes frozen `gram-rpc`'s `1 MiB` (`1,048,576 B`) `HARD_MAX_SEND_RAW_TRANSACTION_BYTES` ceiling with **`~375 KiB` headroom**, and draws `~0.65 MiB` from the `32 MiB` `LARGE_BODY_GLOBAL_BUDGET` RAII budget (allowing ~48 concurrent raw-tx submissions before HTTP `503` backpressure).
2. **Theoretical Upper-Bound Mismatch — FLAGGED FOR AUDIT 1 REVIEW (Frozen File Left Untouched):**
   - Consensus allows `MAX_PROOF_V1_BYTES = 524,288 B` (`512 KiB`). A hypothetical transaction whose proof sits right at `512 KiB` (`~528 KiB` binary) hex-encodes to **`~1,057 KiB` (`~1.03 MiB`)** JSON.
   - Such a theoretical worst-case payload would pass `public_rpc` (`2 MiB + 64 KiB`) and consensus validation, **but would be rejected with HTTP `413` by frozen `gram-rpc`'s `1 MiB` (`1,048,576 B`) hard ceiling** (and `PRE_METHOD_BODY_LIMIT = 1 MiB`).
   - **Recommendation:** Under the frozen `gram-circuit-v1` AIR (`~322–329 KiB` proofs), real transactions never approach `505 KiB`, so this does **not** break any valid `pool_v1` spend today. Do **not** unfreeze `gram-rpc` solely for this unless a coordinated Audit 1 consensus/RPC review raises `HARD_MAX_SEND_RAW_TRANSACTION_BYTES` (and `PRE_METHOD_BODY_LIMIT`) to `2 MiB` alongside any other frozen-file fixes.

---

## 4. `gram-zk-verifier/Cargo.toml` Non-Root Profile Warning

- **Inspection:** Verified that `gram-zk-verifier/Cargo.toml` is **not** in `scripts/frozen_hashes.sha256` (only `gram-zk-verifier/src/{canonical,claim,lib,main,merkle,succinct}.rs` are frozen).
- **Finding:** `gram-zk-verifier/Cargo.toml` carried a redundant `[profile.dev] opt-level = 1` section already declared in root `Cargo.toml`, emitting `warning: profiles for the non root package will be ignored` on every workspace Cargo invocation.
- **Resolution:** Removed the redundant 2-line `[profile.dev]` block from `gram-zk-verifier/Cargo.toml`. All 74/74 frozen hashes remain intact and Cargo now builds with **0 workspace profile warnings**.

---

## 5. Pre-Launch Operational & Public Presentation Checklist

Before flipping the production release switch or publishing `v1.0.0` (target `2027-01-16`):

- [ ] **Generate offline SLH-DSA release keypair** (`minisign -G`, `U0...` public key) on air-gapped hardware; never store `minisign2.key` in this repo or CI.
- [ ] **Stamp official SLH-DSA public key** across `website/` using `./website/scripts/set_release_key.sh <path/to/gram-release-minisign2.pub>` and verify `./scripts/check_prepublic_hygiene.sh --strict-release` exits `0`.
- [ ] **Publish 4-channel trust anchor:**
  1. `https://gram.maximgil.com/.well-known/gram-release-key.txt`
  2. DNS `TXT` record at `_gram-release-key.gram.maximgil.com`
  3. GitHub Actions repository variable `GRAM_RELEASE_PUBKEY` (so `release.yml` hardcodes it into `Gram-Setup.exe` with `/DGramReleaseBuild=1`)
  4. Signed `2027-01-06-identity.txt` + `.minisig2` at `https://gram.maximgil.com/announcements/` and archived Day-1 `[ANN]` thread.
- [ ] **Complete GitHub repository metadata polish** (GitHub Web UI):
  - Set `xhimnijx/gram` **About** description, website (`https://gram.maximgil.com/`), and topics (`rust`, `post-quantum`, `stark`, `plonky3`, `cryptocurrency`, `privacy`).
  - Add bio, avatar, website link, and pin `gram` on `https://github.com/xhimnijx`.
- [ ] **Independent Audit 1:** Hand off `docs/AUDIT_MAP.md`, `scripts/frozen_hashes.sha256`, and this checklist to external reviewers prior to tagging mainnet genesis.
- [ ] **Genesis Bitcoin block-hash anchor:** Publish the signed future Bitcoin block height anchor ahead of `2027-01-16` so nobody (including the maintainer) can pre-mine block 1.
