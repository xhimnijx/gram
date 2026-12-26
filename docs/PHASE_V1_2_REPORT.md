# Phase V1-2 report — `pool_v1` wired into `gram-pow` and `gram-storage`

**Branch:** `pool-v1`. **Base:** V1-1 frozen circuit commit `152c7dd8f1baf5b6f873ef4d8e089395addc809e`. **Status:** implemented and independently verified in the VM; stopped for Antigravity review. `gram-circuit-v1/`, `gram-zk-verifier/`, `relation/`, `methods/guest/`, and `PINNED_GUEST_IMAGE_ID` are untouched. Cargo used `-j 4`; no clean, r0vm proving, or wallet/mempool changes.

## Committed milestones

- `dbd542340df5869cb1f9df4ba614c23df3a49cb3` — `gram-pow` V1 migration and `docs/GRAM_POW_STAGE0_SPEC.md` Rev 2 amendment (included variable-output public-only `CoinbaseV1`, `MAX_REGULAR_TXS=16`, `ct_v1`/view tag, V1 exit layout, `g_pool1`, storage schema/root alignment, under-mint accounting).
- The final commit containing `gram-storage` and this report follows.

## `gram-pow`

- `MAX_REGULAR_TXS=16`; `MAX_BLOCK_BYTES=8,388,608` unchanged.
- `CoinbaseV1` is now a bounded `Vec<CoinbaseOutputV1>` with 1..=128 entries. Each entry is exactly 88 bytes: `value u64 LE >= 1`, `pk:DigestV1` (48 canonical bytes), `rho:[u32;4]`, `rcm:[u32;4]`. No ciphertext is stored. Canonical encoding is 26+88*n bytes; `coinbase_id` uses domain `gram/v1/coinbase-id`.
- `validate_coinbase(&coinbase,&g_pool1,height,fees)` enforces counts, positive values, canonical words, distinct frozen-Poseidon1 note commitments, checked sums and `sum <= subsidy+fees`, returning the actual minted sum. Under-mint is allowed by V1-2 decision; storage records the unallocated reward as burned.
- `DigestV1=[u32;12]`, `hash_pool_v1(g_chain)` gives `g_pool1`; `note_commitment_v1`, `ct_binding_digest_v1`, `ExitOpeningV1`, `validate_turnstile_exit_v1` wrap the frozen circuit native hashes.
- Exact 1,852-byte normal ciphertext layout: byte 0 `0x01`, byte 1 view tag `SHA-512("gram/v1/view-tag"||shared_secret[32]||g_pool1_bytes[48])[0]`, bytes 2..1570 ML-KEM ciphertext, bytes 1570..1852 AEAD ciphertext+tag. Fixed 266-byte note plaintext (value8+rho16+rcm16+226 zero bytes) and 1,635-byte AAD (`"gram/v1/note-aead"||g_bytes||ct[0..1570]`) helpers are exposed. `normal_ct_v1`, constant-time `verify_view_tag_v1`, and panic-safe branchless `classify_tx_kind_v1` are present without pulling KEM/AES or classical-PK code into storage.
- V1 TurnstileExit: `ct0[0..16]=b"GRAMEXIT/V1\0\0\0\0\0"`, `ct0[16..64]=H_EXIT_V1(g_pool1, openings)` using frozen Poseidon1 sponge domain `0x1008`, `ct0[64..1852]=0`, `ct1=[0;1852]`. Opening records are value+pk+rho+rcm (88 bytes); validation recomputes both commitments and requires distinct, positive-value openings.
- All legacy A1 invariants remain: Argon2d v1.3 8 MiB, 316-byte header, Block-1 ASERT, MTP-only consensus bound, least-nonce genesis, work tie-break, canonical codecs and `#![forbid(unsafe_code)]`.

## `gram-storage` v2 (`pool_v1`)

- Schema is tagged **v2**. Dependencies now include frozen `gram-circuit-v1` and `p3-field`; legacy `gram-note`/`gram-tx` dependencies were removed. Storage has `#![forbid(unsafe_code)]`.
- Commitment tree is the exact frozen depth-32 Poseidon1 tree over 48-byte `DigestV1` leaves/nodes/frontier/root; `commitment_path` returns exact 32 sibling digests usable directly by `prove_spend_v1`. The frontier never zeroes a left sibling. The exit ledger uses the same v1 hash style.
- Nullifier set is the path-compressed radix SMT over full 384-bit canonical nullifiers, `H_tag("gram/v1/nf-leaf", key48)` with depth-bound branch hashes and before-image undo.
- Immature queue is dynamic 1..=128 commitments per height slot; activation appends all in index order at `h_create+100`, rollback restores/removes exactly.
- Regular block transactions carry `StatementV1`, `ct0/ct1:[u8;1852]`, and canonical `ProofV1` bytes (cap 524,288). Static validation enforces ct digest, expected `g_pool1`, anchor-ring membership, unspent nullifiers, unique outputs, max 16 transactions and 8 MiB before allocation. Proof verification is direct frozen `verify_spend_v1` via `RealProofV1Verifier`; no mock verifier is reachable in default builds. `test-utils` remains default-off and gates SkipPow/open_with_mode/corruption hooks only.
- Preserved A2 invariants: equal-work smaller-block-id tie-break in `begin_reorg`; poison auto-abort phases and all six failpoint paths; resumable journal; composite `(txid||proof_record)` receipts binding statement+proof; `open`/`open_pinned` state-root, genesis ID/time/nonce validation; bounded undo allocation checks; RootRef leaf depth zero; schema/codec canonicality.
- Accounting for under-mint: `subsidy_issued += subsidy`, `fees_charged=fees_reminted += F`, `coinbase_value += actual_mint`, and `burned += (subsidy+F-actual_mint)`. The audited invariants `fees_reminted==fees_charged`, `active+immature=coinbase_value-fees-exited`, and `active+immature+exits+burned=subsidy_issued` still hold.

## Verification

- `cargo test -j 4 -p gram-pow --release`: **20 passed, 0 failed**. Coverage includes counts 1/2/64/128, rejects 0/129/zero/duplicate/overflow/over-mint, canonical words/encodings, under-mint and fee bounds, frozen hash comparisons, view tag/AAD/plaintext, classification and V1 exit layouts.
- `cargo test -j 4 -p gram-storage --features test-utils --release -- --test-threads=1`: **16 passed, 0 failed, 0 ignored**:
  - 4 library tests: 384-bit radix SMT vs naive oracle/prefix compression, Poseidon1 commitment tree 0..512 leaves vs independent oracle and path, BlockBody OOM path, hostile Undo counts.
  - 6 V1 core tests: schema v2/genesis/pinned reopen, corrupt tip/genesis/undo rejection, dynamic coinbase under-mint/maturity/rollback, all six coinbase-only reorg failpoints, supply invariant.
  - 5 V1 extra tests: anchor-ring wrap at 2,101 blocks and rollback/replay; equal-work smaller-id winner and larger-id rejection; multi-output maturity reorg both ways; poison target at block 1 and block 3; poison mid-abort disconnect/reattach recovery.
  - 1 real-proof end-to-end test: real `Normal` proof P1, a second hiding re-proof P2 for the same statement/txid (distinct bytes, both verify, two composite receipt rows), real `TurnstileExit` proof for the same inputs, heavier branch reorg with real proofs and exit claim retained, exact state equality, MAX16 accepted statically and 17 rejected.
- Independent own run of the storage suite: 16 passed, 0 failed; real-proof file alone **239.77 s**.
- `cargo check -j 4 -p gram-pow -p gram-storage --release`: success; zero crate warnings. The only Cargo warning is the pre-existing workspace-profile notice from frozen `gram-zk-verifier/Cargo.toml`.
- `cargo tree -p gram-storage -e normal,build`: **234 lines, zero forbidden** RISC Zero/libcrux/ML-DSA/RSA/EC/classical-PK matches. `#![forbid(unsafe_code)]` in both crates.
- Independent hashes confirm `gram-circuit-v1/src/circuit.rs` equals commit `152c7dd`; frozen directories and pinned ID unchanged.

## Disclosed limits

- Wallet, mempool and their tests still target the legacy v0/old-coinbase API and are intentionally not migrated or compiled by this phase's gates; Phase V1-3 owns that. `gram-node`/BFT crates likewise remain archived.
- Long chain/extra regression tests use `ValidationMode::SkipPow`; production `Storage::open` is strict. A fully valid strict-PoW genesis was not mined in VM tests.
- MAX16 accept/17 reject is verified statically with a real proof; sixteen independent real proofs were not generated. The E2E test uses three real proofs (two same-txid hiding proofs + one exit), reused across the heavy branch where valid.
- The exact v1 anchor/immature/exit/state-root/txid/proof-record formulas are documented gram-storage choices (the frozen circuit only defines the statement/commitment/proof relation). No node/network/RPC or wallet/mempool integration yet, no r0vm or native proof claim, and no external audit.
- `gram-storage/tests/phase_a2.rs` was replaced by the three v1 test files: functional A2 regression coverage was ported/adapted, not retained as the exact old test source.

Stop for Antigravity Phase V1-2 adversarial review.
