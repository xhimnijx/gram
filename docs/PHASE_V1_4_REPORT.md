# Phase V1-4 report — `pool_v1` wallet hardening and privacy UX

**Branch:** `pool-v1`; **base:** `55a270dfdbd158a78940d9a1a46092b46d4b83eb`. **Scope:** `core/gram-wallet/` only (new modules/tests, `lib.rs`, `pow.rs`, `Cargo.toml`) plus Cargo.lock. All frozen crates — `gram-circuit-v1`, `gram-pow`, `gram-storage`, `gram-mempool`, verifier, relation, guest, pinned ID — are untouched. Cargo `-j 4`, no clean, no r0vm. Status: implementation and VM verification complete for Antigravity review, with residual limitations below.

## Implemented

### Mnemonic, passphrase and subaddress hierarchy

- Embedded BIP-39 English word list (`bip39-english.txt`, 2,048 words), SHA-256 checked in unit test (`2f5eed53…b24dbda`).
- 24-word import/export (256-bit entropy + 8-bit SHA-256 checksum, explicit birthday height) and native 25-word encoding: entropy 256 bits || birthday week 11 bits || 8-bit checksum over entropy+week. `birthday_week = clamp(height/5,040, 0..2047)`. Checksum/typo rejection.
- Optional passphrase Argon2id master key with domain-separated salt `gram/v1/mnemonic-passphrase`. Production profile `m=65,536 KiB,t=3,p=1`; fast `m=64 KiB,t=1` is accepted only with test utilities.
- Deterministic canonical `sk_idx:[u32;4]` via rejection sampling of SHA-512(`gram/v1/subaddr-sk` || master || account || idx || counter), `pk_idx = hash_addr_v1(g_pool1,sk_idx)`, ML-KEM keypair from 64-byte SHA-512(`gram/v1/subaddr-kem` || master || account || idx). Configurable gap 1..=64. `FullViewKeyV1` contains g_pool1, birthday, account, gap, `(idx,pk,ek,dk)` and no `sk`. Secrets zeroized with `Zeroizing`/`ZeroizeOnDrop`.

### Addresses and payment URIs

- `NetworkId::{Mainnet,Testnet,Regtest}` HRPs `gram1`/`tgram1`/`rgram1`.
- Exact 1,618-byte payload `version=1 || network || pk48 canonical || ML-KEM-1024 ek1568` + 8-byte checksum `SHA-512("gram/v1/address-checksum" || hrp || payload)[..8]`; lowercase Bech32 alphabet, long addresses without the 1,023-char BCH limit.
- Strict decoder rejects mixed case, wrong HRP, invalid characters, wrong length, bad checksum, noncanonical pk words and invalid ML-KEM ek. `PaymentUriV1` formats/parses `gram:<address>?amount=<atoms>&memo=<pct-encoded>`.

### Encrypted local cache

- `encsnap` envelope: magic `GRAMWLT1` (8), version1, salt16, m_kib u32, t u32, p u32, nonce12; entire 49-byte unencrypted header is AES-256-GCM AAD; Argon2id key is `Zeroizing`; fresh OS salt and nonce every seal. Production KDF minima m>=65,536 KiB,t>=3,p>=1; fast params only test/`test-utils`.
- `PowWallet::open_encrypted*`, `restore_from_mnemonic(_blocks)(_encrypted)` and `persist_state` wire it into redb persistence. Snapshot serializes the full key set, gap/subaddress metadata, notes/payment history, pending spends and commitment log. Reopen with only the primary `WalletKeys` restores all extra subaddress keys. Wrong password/tampered AAD/ciphertext/tag returns `DecryptionFailed`; corrupt header/length returns `CorruptState` without panic. Atomic scan staging persists staged state before live swap.

### Zero-change memos, outgoing recovery, payment proofs

- Memo region 226 bytes: type00 empty/zero tail; type01 length1..224 UTF-8/zero tail; type02 outgoing record (`recipient_pk48`, `sent_value u64`, `sent_rho16`, `sent_rcm16`, `sent_shared_secret32`, length byte<=104, UTF-8 bytes, zero tail).
- `memo.rs`+`lib.rs` scan integration: positive values decrypt and credit with commitment match; value-zero type02 with commitment match records an `OutgoingPaymentRecord` and never credits a note; zero-value other memos return `NotMine`. All post-decapsulation failures remain uniform `NotMine`.
- `encrypt_outgoing_record_output_v1` builds a valid value-zero self change output carrying memo02; normal `encrypt_note_v1` still rejects value zero.
- `PaymentProofV1` canonical 241-byte binary with `GRAMPAY1` magic plus hex/base64. `verify_payment_proof_v1` checks canonical fields/g_pool1/recipient/value, canonical txid, output index, note commitment, view tag, AEAD with frozen AAD, and bit-for-bit plaintext equality; returns verified value and optional memo. `PowWallet::export_payment_proof(txid)` uses live or recovered payment history.

### Coin selection, fee tiers and consolidation

- `FeeTier::{Standard=10_000, Priority=20_000, Urgent=50_000}`. Deterministic 2-in/2-out selection: exact/smallest covering one note (one real + one dummy), otherwise best two-note covering pair with exact/minimal excess and deterministic tie-break. Fragmented balance returns `FragmentedBalance {max_two_note_spendable,total_spendable,fee,recommended_consolidations}`. Spent/locked/pending notes excluded, confirmation/maturity respected.
- `consolidation_plan_v1` and actual `PowWallet::build_consolidation_tx(fee_tier, prover)` select the two smallest spendable notes, require sum>fee, split remainder into two self outputs, reserve inputs and produce a prover-backed `BlockTransaction` (not plan-only).

### Watch-only and cold signing

- `WatchOnlyWallet` initializes from `FullViewKeyV1`, holds no spend key, scans chain blocks via `scan_block`/`scan_storage`, detects coins across subaddresses, maturity/confirmation candidates and fragmented balances.
- `UnsignedSpendBundleV1` magic `GRAMUSB1`, canonical bounded encoding and checksum, with g/anchor/height/fee, up to 2 input descriptors (dummy flag, subaddress, value,rho,rcm,path bits,siblings32), recipient/change outputs, ct0/ct1 and optional exit openings.
- `ColdSignerV1` holds only keys from the mnemonic, no redb/chain DB. `inspect` verifies canonical fields, exact u64 conservation, real-input derived pk and 32-level Poseidon root, anti-hijack change pk, ct binding/classification and exit openings, returning `ColdSignSummary`. It accepts one real input by synthesizing a fresh valid zero dummy or two real inputs. `sign(&bundle,&RealSpendProverV1)` returns `SignedTransactionBundleV1` with a finished `gram_storage::BlockTransaction` and real `ProofV1`.

## Verification (VM, `--release`, `-j 4`)

Complete command: `cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1` → **24 passed, 0 failed, 0 ignored**:

- library: 1 wordlist SHA-256 test, 0.02 s.
- `v1_wallet`: 13 passed, 433.56 s — all prior pool_v1 wallet tests including real wallet/storage E2E, real three-proof wallet→mempool→storage lifecycle, atomic reorg, view-tag telemetry and secret/error-hardening regressions.
- `v1_4_wallet_core`: 5 passed, 20.36 s — mnemonic 24/25/birthday/passphrase/subaddress/checksum, address/URI, encrypted snapshot, memo00/01/02 and payment proof, fee tiers/watch-only/consolidation plan.
- `v1_4_restore_encrypted`: 3 passed, 49.42 s — actual encrypted PowWallet wrong-password/bitflip/nonce uniqueness, encrypted multi-subaddress key-set restore and spend, restore-from-25-seed payments for positive and zero change, export/verification, consolidation maturity.
- `v1_4_cold_e2e`: 2 passed, 181.64 s — real cold-sign cross-subaddress proof through `RealSpendProverV1`/`RealMempoolVerifierV1`/storage/recipient memo/payment proof; real mnemonic-restored consolidation through mempool/storage.
- `cargo check -j 4 -p gram-wallet --release`: success, **zero crate compiler warnings**; only the pre-existing frozen workspace-profile notice.
- `cargo tree -p gram-wallet -e normal,build`: 298 lines, zero forbidden RISC Zero/`libcrux-ml-dsa`/pqcrypto/RSA/EC/classical-PK matches. New normal deps are `argon2` and `sha2`; ML-KEM-1024 retained from workspace.
- `#![forbid(unsafe_code)]` retained. Frozen files and pinned ID unchanged.

Evidence: [full wallet release log](../phase4/v14-final-wallet-tests.log), [release check](../phase4/v14-final-check.log), [wallet tree](../phase4/v14-final-tree.txt).

## Honest residual limitations

- Birthday restore skips beneficial *attribution* below `birthday_height` (no coinbase ownership credit, no Normal ciphertext decryption or memo/payment recovery before birthday) but still replays all canonical block headers/bodies from genesis to rebuild the authenticated Poseidon commitment log. It is not a storage-snapshot fast-forward from an arbitrary birthday.
- `WatchOnlyWallet` holds no `sk` and therefore cannot compute protocol nullifiers itself; its candidate/fragmented list is accurate for received notes/maturity but does not exclude notes spent by the spender. Full unspent accounting requires the online full wallet or storage's spent-nullifier set plus a scoped view derivation.
- The cold-sign E2E real proof spends two real inputs from subaddresses 0 and 3. One-real auto-dummy cold signing is checked against the full native relation with the mock prover, not a separate real-plonk proof test. The real proof E2E uses one fresh proof and a fresh mempool at the tip; no real mempool reorg/resurrection is combined with it.
- `build_consolidation_tx` builds one two-note self-spend per call; no batched multi-transaction `max_txs` executor is implemented (consolidation plans can recommend multiple). It uses real proving in the release E2E.
- Encrypted atomic rollback on invalid competing block shares the tested HIGH-3 staging path but is not separately exercised with password-encrypted persistence. All encrypted snapshot tests and plaintext HIGH-3 tests pass.
- New `gram-wallet` APIs do not migrate `gram-cli`/node callers; full-workspace build is not a V1-4 gate. Wallet relies on storage/node for PoW and proof validity outside its own checks. No external audit or native-hardware performance claim.

Stop for Antigravity Phase V1-4 adversarial audit.
