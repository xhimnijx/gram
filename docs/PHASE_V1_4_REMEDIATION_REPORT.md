# Phase V1-4 red-team remediation report

**Branch:** `pool-v1`; **base:** `dce6a78b17ccee1b1496fd9c9ac8c552c5e99cab`. **Scope:** only `core/gram-wallet/src` and its integration tests; no `.rs`, `Cargo.toml`, `Cargo.lock`, frozen crate, `gram-node`, `scripts/frozen_hashes.sha256`, or target-gram changes. Cargo `-j 4`, no clean, no r0vm.

## Findings fixed

- **CRITICAL-1 — payment proof is transaction-bound.** `verify_payment_proof_v1` now takes `(&PaymentProofV1, &gram_storage::BlockTransaction, &DigestV1 expected_g_pool1, &DigestV1 expected_recipient_pk, u64 min_value) -> Result<VerifiedPaymentV1, WalletError>`. The weak overload was removed. It checks proof/tx/expected pool identity, canonical fields, recipient/value/minimum/output index, canonical transaction ID, Normal-only kind, statement `cm_out[index]`, recomputed commitment, version/view tag/AEAD with frozen AAD, exact plaintext fields/memo, and rejects `MemoV1::Outgoing`. Regression covers Alice self-payment forged as a merchant receipt, wrong index, below-minimum value, TurnstileExit and outgoing-change proof rejection.
- **HIGH-1 — private outgoing-view key authentication.** A 32-byte private `ovk` is derived for mnemonic wallets from SHA-512(`gram/v1/ovk` || master || account LE) and for legacy seed wallets from SHA-512(`gram/v1/ovk-seed` || seed). It is carried by `WalletKeys`, `FullViewKeyV1`, encrypted wallet state, `WatchOnlyWallet`, and `ColdSignerV1`, with zeroization and redacted Debug, and is never placed in a public address. Memo02 now has the exact 226-byte layout with a 16-byte constant-time `ovk_mac` and memo length <=88. `scan_output_v1`, `PowWallet::prepare_block`, and `WatchOnlyWallet::scan_block` authenticate the MAC. The two scanners also verify the sibling output commitment, view tag, AEAD opening, plaintext and memo; full-wallet scanning additionally requires that at least one transaction nullifier is known/owned/spent by the wallet. Tests show Mallory, holding only Bob's public address, cannot inject value-zero or positive memo02 into either scanner, while Bob's legitimate sends recover after 25-word restore and in watch-only scanning.
- **HIGH-2 — cold signer does not trust host ciphertexts.** Normal `UnsignedSpendBundleV1` now carries canonical recipient pk, FIPS-203-validated `recipient_ek`, recipient value/rho/rcm and UTF-8 memo<=88, plus a mandatory self change descriptor with subaddress<64. Real input and change subaddresses must be <64 in inspect/sign/decode. `ColdSignerV1` validates ek coefficients, memo/conservation/canonical ownership/pk/path/exit fields, constructs Normal `ct0` internally with fresh OS KEM encapsulation to the recipient ek, constructs `ct1` to the signer's change ek with `ovk`-authenticated memo02 using `ct0`'s shared secret (positive or zero change), and constructs canonical exit ciphertexts for TurnstileExit. Binding digest is computed inside the signer before the real proof. Tests reject subaddress 64/u32::MAX/input64, invalid ek coefficient 3329, and verify real cold Normal recipient decryption/memo/payment proof plus sender full-wallet/watch-only recovery, and cold TurnstileExit ciphertexts.
- **HIGH-3 — consolidation actually reduces note count.** The signing path uses a deterministic `(value,height,commitment)` sort, `checked_add`, and requires `sum>fee` even when remainder is one atom. It emits exactly one spendable self output `sum-fee` (memo Empty) and one value-zero self output with fresh random openings and memo Empty, never credited or recorded as an outgoing payment. Commitment distinctness and conservation are checked; normal encryption still rejects zero values. Tests cover four 40,000 notes consolidating twice to `[70_000,70_000]` with max-two capacity 80,000 -> 110,000 -> 140,000; `[5_000,5_001,50_000]` with Standard fee 10,000 merges to a one-atom note rather than returning None; and real storage/mempool consolidation.
- **MEDIUM-1 — canonical mnemonic input.** Mnemonics are parsed/validated first and Argon2id master derivation uses the canonical parsed 32-byte entropy plus optional passphrase. Newlines, tabs, extra spaces and equivalent 24/25-word encodings of the same entropy derive identical master key, FullViewKey, ColdSigner and restored balances. Tests included.
- **MEDIUM-2 — checked coin-selection sums.** The two-note loop uses `checked_add` and skips overflowing pairs. Regression `[100, u64::MAX-10]` at target `u64::MAX-10_000` returns Fragmented, never an overflowing BestTwo.
- **LOW-1 — residual validation, zeroization, KDF bounds.** Memo02 UTF-8 is enforced in encode/decode and scan failures collapse to `NotMine`; Payment URI format/parse reject amount zero and memo >224 bytes. `ParsedMnemonicV1` zeroizes/drop and redacts entropy Debug. Subaddress derivation streams SHA-512 updates without a concatenated secret Vec; 64-byte intermediates, sk and ovk are Zeroizing. Snapshot encode plaintext and decrypted plaintext are Zeroizing. Secret fields are zeroized/redacted. Both mnemonic and snapshot Argon2id gates enforce `m<=262144`, `t<=8`, `p<=4` with production minima and test-only fast parameters.

## Independent verification

- `./scripts/check_invariants.sh`: **exit 0**, 32/32 frozen hashes matched, unsafe gate passed for five crates, and default plus `--all-features` dependency trees for all five crates had zero forbidden matches. This also confirms no modifications outside wallet.
- `cargo check -j 4 -p gram-wallet --release`: success with **zero crate compiler warnings**. Only the pre-existing frozen workspace-profile warning appears.
- `cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1`: **27 passed, 0 failed, 0 ignored**:
  - library: 1 passed, 0.02 s.
  - `v1_4_cold_e2e`: 2 passed, 168.92 s (real proofs).
  - `v1_4_restore_encrypted`: 6 passed, 67.15 s (new Mallory/OVK, nullifier defense, consolidation determinism, encrypted restore).
  - `v1_4_wallet_core`: 5 passed, 23.51 s.
  - `v1_wallet`: 13 passed, 475.58 s (all prior real-proof and regression suites).
  - Doc-tests: 0.
- The final run was executed independently by the lead after the last Debug-redaction edit; logs are in [wallet tests](../phase4/v14rem-wallet-tests.log), [release check](../phase4/v14rem-check.log), and [invariant gate](../phase4/v14rem-invariants.log).
- Changed files are exactly nine wallet source files and three wallet integration test files. No Cargo/frozen/scripts/CI changes.

## Residual notes

- `WatchOnlyWallet` still cannot derive protocol nullifiers without `sk`; its candidate detection is not itself an unspent-balance authority. The new memo02 defense for watch-only uses OVK MAC and sibling cryptographic checks, plus full-wallet nullifier defense-in-depth.
- The public planning helper `coinselect::consolidation_plan_v1` sorts its public `CoinCandidateV1` id/value view; the actual signing/consolidation path uses the new `(value,height,commitment)` helper and is the tested path. No claim is made that planning helper is the signing path.
- Legacy CLI/node consumers remain outside V1-4 scope; no full-workspace gate or external audit is claimed.

Stop for Antigravity Phase V1-4 Round 2 sign-off.

## Round 2 addendum — `[R2-HIGH-1]` and zeroization polish

Base for this addendum: `c7634d58d8a741840be5b24df086689691cb9555`. Only `core/gram-wallet/src/{lib,memo,payment,pow}.rs` and `tests/v1_4_restore_encrypted.rs` changed; no Cargo, dependency, CI, script, or frozen-crate edit.

- **Spendable credit is decoupled from outgoing-history authorization.** `PowWallet::prepare_block` no longer `continue`s when memo02 sibling/MAC verification or the sender-nullifier check fails. It always credits a positively-valued note returned by `scan_output_v1` and commits to this wallet's `pk`/`sk`; only `payments.push(..)` is gated by both authentication and `nf_known`. `nf_known` matches wallet-owned notes plus notes created earlier in the same block; the dead spent-nullifier-map term is removed.
- `scan_output_v1` accordingly returns an unauthenticated positive memo02 output as a spendable note with `outgoing=None`; invalid-MAC value-zero memo02 remains `NotMine` and never credits or records. Authenticated outgoing records keep the full MAC + sibling + nullifier checks.
- Existing leaked-OVK/Mallory and nullifier defense tests were updated to assert the correct distinction: outgoing `payments` stay empty, while legitimate positive-value funds committed to `pk` are credited. Two new synthetic-block regressions reproduce the flows:
  - cross-subaddress cold spend: input on subaddress 5, positive 60,000 change to subaddress 0, scanned by gap-1 wallet owning subaddress 0; balance equals watch-only 60,000 and payments stay empty;
  - birthday restore: pre-birthday funding on subaddress 0, spend at the explicit birthday height routing 40,000 positive change to subaddress 0; restore credits the birthday note with total balance 40,000.
- Zeroization polish: transient derived AEAD key/nonce and decrypted plaintext buffers in `verify_outgoing_record_against_tx_v1` and `verify_payment_proof_v1` are `Zeroizing`, matching `decrypt_output_plaintext`.

**Verification:** `./scripts/check_invariants.sh` exit 0 (32/32 frozen hashes, unsafe gate, zero forbidden crates default/all-features); `cargo check -j 4 -p gram-wallet --release` success with zero crate warnings. Full independent `cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1`: **29 passed, 0 failed** (library 1, cold real-proof E2E 2, restore/encrypted/R2 regression 8, wallet core 5, legacy wallet suite 13). Logs: [wallet tests](../phase4/r2-own-wallet-tests.log), [check](../phase4/r2-final-check.log), [invariants](../phase4/r2-invariants.log).

Stop for Antigravity Phase V1-4 Round 3 quick sign-off.
