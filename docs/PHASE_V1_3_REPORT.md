# Phase V1-3 report — reorg-safe `pool_v1` wallet and DoS-bounded mempool

**Branch:** `pool-v1`; **baseline:** frozen `4a726843cabf94ee4ec73213d640e69e107d7df7`. **Status:** implemented and independently verified in the VM; stopped for Antigravity V1-3 review. No edits to frozen `gram-circuit-v1`, `gram-pow`, `gram-storage`, `gram-zk-verifier`, `relation/`, `methods/guest/`, or `PINNED_GUEST_IMAGE_ID`. Cargo `-j 4`; no clean, r0vm proving, or non-target crate changes.

## Wallet (`gram-wallet`)

- `#![forbid(unsafe_code)]`; legacy v0 `gram-note`/`gram-tx` wallet API and its tests/benchmark were replaced. New `pool_v1` identity: canonical `sk:[u32;4]`, `pk=hash_addr_v1(g_pool1,sk)`, and ML-KEM-1024 keypair.
- `ct_v1` encryption uses frozen layout: normal byte0 `0x01`, view tag from shared secret + `g_pool1`, KEM ciphertext bytes 2..1570, AEAD payload bytes 1570..1852. AEAD key/nonce derive from domain-separated SHA-512(`"gram/v1/wallet/aead-key-or-nonce" || shared_secret || gbytes`), with frozen plaintext (`value>=1`, canonical rho/rcm, 226 zero padding) and frozen AAD. The wallet constants are isolated in `lib.rs`.
- Fast scan: Coinbase public outputs match `pk` and recompute commitments; Normal outputs decapsulate first, immediately check the 1-byte `verify_view_tag_v1`, and only on a hit decrypt AEAD. On a hit it verifies plaintext shape, padding, canonical words, value>=1 and exact `note_commitment_v1 == statement.cm_out_j`. Telemetry counts `kem_decaps`, `view_tag_hits`, `aead_decrypts`, plaintext notes and outputs. Test with 256 outputs shows 4 owned / 252 foreign, KEM decaps=256, AEAD calls only for view-tag hits.
- Durable per-height state includes block/parent/height, ordered Poseidon1 commitment log (coinbase activations then Normal outputs; never exits), notes, activations at `h_create+100`, nullifier spends, pending reservations and canonical roots/anchor history. Reorg handling walks to the common ancestor, removes orphan-created notes/activations, restores orphan-only spends, clears orphan locks, rewinds the local depth-32 Poseidon1 tree and rebuilds witnesses against the new root. Confirmations are canonical `tip-height+1`; Normal default 6 configurable; coinbase spendable only from `h_create+105`.
- `RealSpendProverV1` calls frozen `prove_spend_v1`; the only fast/mock prover is `#[cfg(any(test, feature="test-utils"))]`. Supports 1-real+1-dummy (fresh valid zero-value dummy opening/nullifier) and 2-real spends, plus real-shape `TurnstileExit` construction/tracking.
- Pending outgoing records include txid, anchor root/height, both input IDs/nullifiers, outputs, fee and lineage. Conflicting confirmed inputs drop the tx, release locks and emit `ConflictConfirmedSpent`. An orphaned/outside-window anchor rebuilds fresh Poseidon1 witnesses and invokes the prover; the old proof is never reused. A failed replacement remains non-broadcastable.

## Mempool (`gram-mempool`)

- `#![forbid(unsafe_code)]`. Rewritten `pool_v1` API, with legacy A3 aliases retained. Transactions are frozen `gram_storage::BlockTransaction` (`StatementV1`, `ct0/ct1`, canonical proof bytes <=524,288, optional exit openings).
- Production `RealMempoolVerifierV1` calls frozen `verify_spend_v1` directly; `CountingProofVerifier`/mocks exist only under `cfg(any(test, feature="test-utils"))`. No default mock verifier.
- Exact receipt key `(txid,SHA-512(statement_bytes),SHA-512(proof_bytes))`, cap 8,192 deterministic LRU. A cached receipt is accepted only for exact bytes.
- Zero-token pre-verification checks statement invariants and `g_pool1`, ciphertext classification and `ct_binding_digest_v1`, Normal/TurnstileExit validation/no spurious openings, canonical `ProofV1::decode`/size cap, anchor-window membership, canonical spent nullifiers and commitment collisions through read-only `ChainStateView` implemented for real `gram_storage::Storage`; mempool-wide conflicts except same-txid reproof.
- Disconnect places non-coinbase regular txs in bounded 512-entry orphan pool, never the verify queue. Resurrection drops canonical-spent/known/confirmed/outside-window and accepted/pending conflicts, orders by exact `u128` fee-rate descending then txid ascending, caps 32 per disconnected block and uses cached receipt with zero verifier calls. Orphaned-anchor txs are never resurrected.
- Deterministic injected `Clock`/`ManualClock`: per-peer burst 8, at most 8 queued/in-flight, refill 1/10s; global burst/refill 32/10s; same-txid re-proof charges global (and peer) token, once per 6 canonical blocks, one outstanding, atomic swap only after success; failure preserves the old accepted proof/receipts.
- Template selects up to 16 conflict-free accepted txs by exact `u128` fee rate/txid order, bounded by 8 MiB including worst-case 128-output public coinbase (26+88*128=11,290 bytes) and framing.

## Independent verification

- `cargo check -j 4 -p gram-wallet -p gram-mempool --release`: success; zero crate compiler warnings. Only pre-existing workspace-profile warning from frozen `gram-zk-verifier/Cargo.toml`.
- `cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1`: **10 passed, 0 failed, 0 ignored**, 417.55 s. Covers identity/ct_v1/view-tag telemetry with 256 outputs, coinbase maturity/activation reorg, dummy Normal/TurnstileExit shapes, pending conflict drop/release, orphan-anchor fresh-witness reproof, durable snapshot, randomized multi-branch storage-independent oracle with variable maturity, 2,106-block anchor-window wrapper, real wallet/storage E2E (2 real proofs) and the real lifecycle:
  - **3 real Plonky3 proofs** through `RealSpendProverV1`, all mempool admissions through `RealMempoolVerifierV1`;
  - real Normal wallet A -> real mempool -> template -> storage -> wallet B view-tag scan;
  - reorg orphans anchor, wallet A rebuilds witnesses and generates a different real replacement proof, which verifies and confirms on branch B;
  - second reorg plus real conflicting spend drops pending P2 via `ConflictConfirmedSpent`, releasing locks;
  - real TurnstileExit through mempool/template/storage records exit claim and not commitment leaves.
- `cargo test -j 4 -p gram-mempool --features test-utils --release -- --test-threads=1`: **32 passed, 0 failed, 0 ignored**, 9.10 s. Includes 25 shallow reorgs with 3 cached txs and zero extra verifier calls, caps 32/512/8192, token/reproof storm limits, failed replacement preserves old, invalid static cases consume zero tokens, real `Storage` adapter reading genesis/empty sets, template 16/worst-case coinbase size, and direct `RealMempoolVerifierV1` rejection of a synthetic non-proof.
- Dependency audits: `cargo tree -p gram-mempool -e normal,build` 254 lines and `-p gram-wallet` 296 lines, both zero RISC Zero, ML-DSA (`libcrux-ml-dsa`), RSA, EC/classical-PK matches. ML-KEM-1024 from the workspace crate is retained for note encryption. Both crates retain `#![forbid(unsafe_code)]`.
- Frozen comparison against `4a72684` shows no diff in `gram-circuit-v1`, `gram-pow`, `gram-storage`, verifier, relation, guest or pinned ID.

Evidence: [wallet release log](../phase4/v13-own-wallet.log), [mempool release log](../phase4/v13-own-mempool.log), [release check](../phase4/v13-final-check.log), [wallet tree](../phase4/v13-tree-wallet.txt), [mempool tree](../phase4/v13-tree-mempool.txt).

## Disclosed limits

- The combined real lifecycle uses a **fresh mempool instance per branch stage**; it proves real admissions/verification/templates and real wallet reproof/conflict behavior, but does not exercise mempool disconnect/resurrection/reconcile during those reorgs. Mempool resurrection is covered by the zero-verifier-call synthetic-cache tests, not by real STARK proofs.
- The real conflicting-spend case re-verifies the original real P1 on branch C; it is a genuine real-proof conflict, not a newly generated competing proof.
- Real Plonky3 proofs cover 2-real Normal, the real reorg replacement and TurnstileExit. The 1-real+1-dummy path is checked against the native relation/test prover, not a real Plonky3 proof. The randomized multi-branch oracle and 2,106-block wrapper use the test-only prover; storage-backed real-proof tests are the lifecycle and focused maturity/reorg cases.
- The real lifecycle test adds three proofs and takes ~252 s in isolation; full wallet release suite is 417 s. This VM is QEMU TCG; no consumer-hardware performance claim is made here.
- Old v0 wallet/mempool APIs and their legacy tests were removed or replaced; `gram-cli`, `gram-node`, `gram-net`, `gram-consensus`, and other v0 consumers are not migrated by V1-3. A full-workspace build is therefore not a valid V1-3 gate yet.
- Wallet relies on storage/node for PoW and proof validity outside its own relation/commitment checks; full-state snapshot persistence is not size-optimized; mempool `ChainStateView` scan on real `Storage` is read-only but O(chain/leaves), intended for correctness until a node index exists.

Stop for Antigravity Phase V1-3 adversarial audit.
