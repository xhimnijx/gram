# Gram Phase 2 review patches and Phase 3 Track A report

**Branch:** `phase3-wallet`, branched from patched `phase2-core`. **Status:** Phase 3 Track A complete for review; paused before Phase 4. No `risc0-zkvm` dependency, `r0vm` use, `cargo clean`, or bytecode/proof-backend work was added to the wallet track. Cargo test/build commands used `-j 2`.

## Part A — Mandatory Phase 2 review patch

Committed on `phase2-core` before branching (`9ddfa86daa0d0b2c3dd81d03cfa23dcd7ffa329a`):

1. **Validator keys in `g`.** `gram-types` now derives a 64-byte validator ID as `SHA-512("gram/v0/validator-id" || 0x00 || raw 2,592-byte ML-DSA-87 public key)`. The canonical chain-ID preimage contains the ordered **64-byte IDs**, not 32-byte keys or the raw public keys. `gram-state` and the Python oracle were updated; the official-state vectors now carry raw public keys and the oracle derives their IDs independently.
2. **Statement tag and length.** The domain is now `gram/v0/statement` (17 bytes), followed by `0x00`. The canonical statement is therefore **547 bytes**, not 554. All core constants, assertions, `ProofVerifier` documentation, the generator and the Python oracle were updated.
3. **Fixed ciphertext and scaling boundary.** `gram-tx` enforces the fixed 1,852-byte encrypted-output width, composed of 1,568-byte ML-KEM ciphertext, 12-byte nonce, 256-byte zero-padded plaintext and 16-byte GCM tag; decoding cannot accept a variable `ct_j`. The state-root doc now explicitly labels the sorted-set digest `O(N log N)` as testnet-only and requires a maintained Merkle/accumulator commitment before production.

The patched Rust suite passed **19/19 tests**. The independent oracle passed with **547-byte** statements and vector SHA-256 `1066882aca2bee35133995b4216de52cd56662ddf6900d3f703512098a411a0a`.

## Part B — Phase 3 crypto and wallet

### Dependencies

- `libcrux-ml-kem` **0.0.13**, only `mlkem1024` and `std` enabled.
- `libcrux-ml-dsa` **0.0.13**, only `mldsa87`, `std`; this is newer than the RUSTSEC-2026-0076/0077 fix boundary 0.0.8. It is feature-gated as `ml-dsa` and used only by the validator-key module and its conformance tests. The wallet enables only the `wallet` feature, and `cargo tree -p gram-wallet` contains neither `libcrux-ml-dsa` nor any spend-side signature call.
- `aes-gcm` **0.10.3**, `hkdf` **0.12.4**, `hmac` **0.12.1**, `sha2` **0.10.9**, `getrandom` **0.3.4**.
- `cargo tree -p gram-crypto` and `-p gram-wallet` were checked for `risc0*`, `rsa`, `ring`, `p256`, `p384`, `ed25519`, `x25519`, `curve25519`, `secp*`, `dalek`, `k256`, `elliptic`, `pairing`, `bn254`: no match. The trees contain the pinned PQ crates, symmetric/hash primitives and their supporting Rust crates. Evidence: [crypto tree](../phase3/tree-crypto.txt), [wallet tree](../phase3/tree-wallet.txt).

### `gram-crypto`

Provides fixed-size wrappers for ML-KEM-1024 key generation, validated encapsulation and validated decapsulation; feature-gated ML-DSA-87 validator key generation/sign/verify; AES-256-GCM; HKDF-SHA-512; HMAC-SHA-512; SHA-512; and OS randomness. Validation failures map to structured errors, and the wallet's trial path maps KEM/tag failures to one `NotMine` outcome. These wrappers are implementation integration, not a new cryptographic proof or side-channel audit.

**Official FIPS evidence.** [Phase 3 KAT subset](../spec/kats/phase3_official_kats.json) contains selected cases copied without changing values from NIST ACVP-Server commit `3adf0837732eab0f801b387692b2db2166687208` (retrieved 2026-12-25). Source-file SHA-256 values are recorded in the JSON. It covers ML-KEM-1024 keyGen, deterministic encapsulation, decapsulation and ML-DSA-87 keyGen, deterministic external-pure sigGen, and positive/negative external-pure sigVer. Both KAT tests pass; KAT file SHA-256 is `5985ce505beebe916b0afe94345572f42b50d0561741b0ed29072f39c0e9aa7d`. See [crypto-kat.log](../phase3/crypto-kat.log).

### `gram-wallet`

**Key derivation.** A 256-bit seed is expanded with HKDF-SHA-512 using `g` as salt and distinct info domains `gram/v0/wallet/sk-spend`, `gram/v0/wallet/nk`, and `gram/v0/wallet/kem-seed`. Each info is `domain || g || account_u32_le`; the two per-address domains additionally append `address_index_u32_le`. The KEM info expands to a 64-byte keygen seed which produces `(dk_kem,ek_kem)` through libcrux; `sk_spend` and `nk` are independent 32-byte outputs. `ak`, `nfpk`, `h_ek`, and hidden address `A` follow the frozen Rev 3 formulas. One KEM/scanning key is shared across all spend addresses in a wallet, so `A` differs while `h_ek` is shared.

**Encryption.** The pre-encryption transcript is

```text
T_j = SHA-512("gram/v0/ct-pre" || 0x00 || g || version || j_u8 || C_j ||
              h_ek || ct_kem || nonce)
```

It contains no `A`, no AEAD ciphertext/tag and no `Hct`. The shared secret from ML-KEM-1024 is expanded by HKDF-SHA-512 with salt `T_j` and info `"gram/v0/note-key" || g` to a 32-byte key. The plaintext is exactly 256 bytes: version (1), asset (2, zero), value (8), `A` (64), `rho` (32), `rcm` (32), then 117 zero padding bytes. AES-256-GCM uses a fresh 96-bit OS-random nonce and AAD `T_j`. Only after the tag exists is the 1,852-byte `ct_j` assembled and `Hct_j` computed with the post-encryption hash. Production `encrypt_note` obtains both encapsulation randomness and nonce from `getrandom`; no caller-supplied randomness path is public.

**Scanning.** One scanning context does one full ML-KEM decapsulation, one HKDF, and one AEAD attempt per output. The same `h_ek` scanning key decrypts for all spend addresses; the recovered plaintext `A` selects the address. A wrong key, altered KEM ciphertext, nonce, tag, commitment or output index collapses to `NotMine`; only an authenticated note that fails strict structure yields a distinct rejection. Authenticated invalid padding is rejected. The test suite includes mutating each ciphertext region, truncation, changed output index and commitment, authenticated bad padding, commitment mismatch and substituting post-encryption `Hct` into the KDF/AAD (tag failure). Each trial attempt is fixed-work at the wrapper/primitive level, but the implementation is not a replacement for constant-time and timing analysis of the complete wallet host, which was not performed.

**View key.** `ViewKey { ak, nfpk, h_ek, dk_kem, nk }` has exactly the approved five fields and no `sk_spend`. Tests decrypt, recompute the note opening and compute the same nullifier as the wallet, while observing no spend-key field or spend API. A view key can decrypt other addresses sharing the same scanning key because `dk_kem` is shared; its explicit address check is the access boundary. Disclosure loses privacy, not spend authority under the proof soundness assumption.

**Dummy construction.** `fresh_dummy_input` draws independent OS-random `sk_spend`, `nk`, scan KEM key, `rho` and `rcm`, frames the valid zero-value address/commitment/nullifier, and does not insert the commitment. `fresh_dummy_output` creates a throwaway hidden wallet address, encrypts a value-zero note with a full valid ML-KEM/AES-GCM ciphertext and discards the secrets. Tests confirm two dummy inputs are distinct and zero-valued, and that a dummy-output ciphertext does not decrypt for an unrelated scanning key.

### Test and benchmark results

Command (from `/home/gram/gram`, shared TCG VM, Cargo `-j 2`):

```text
cargo test -j 2 -p gram-codec -p gram-types -p gram-note -p gram-tx \
  -p gram-state -p gram-crypto -p gram-wallet
```

**27 tests passed, 0 failed:** core 19, official KATs 2, wallet 6. The wallet tests cover deterministic/domain-separated key derivation, roundtrip encryption/scanning with a shared scanning key across eight addresses, wrong-key non-match, malformed length, ciphertext/tag/AAD tampering, authenticated bad padding, commitment mismatch, Hct substitution, view-key decryption/nullification without a spend secret, and fresh dummy construction.

**Scanning benchmark.** `cargo run -j 2 --release -p gram-wallet --bin scan_bench` ran on the shared QEMU TCG VM (8 outputs; every candidate key tried; three warmed rounds; hits 8 per round):

| Candidate scan keys | Attempts (all rounds) | Median per attempt |
|---:|---:|---:|
| 1 | 24 | 787.6 µs |
| 4 | 96 | 780.1 µs |
| 16 | 384 | 952.5 µs |
| 32 | 768 | 847.8 µs |

These are **TCG-emulated VM measurements, not a native consumer-CPU baseline** and vary with shared VM load. They show the expected linear number of trial attempts and complete scanning across every key. They do not establish a native performance ceiling. Evidence: [scan-bench-tcg.log](../phase3/scan-bench-tcg.log).

## Final canonical statement for Track B

```text
offset  length  field
0       17      ASCII "gram/v0/statement"
17      1       0x00
18      64      g (pre-state chain ID)
82      1       transaction/version byte (0)
83      64      anchor_root
147     8       valid_until u64 little-endian
155     8       fee u64 little-endian
163     64      nf_1
227     64      nf_2
291     64      C_1
355     64      Hct_1
419     64      C_2
483     64      Hct_2
547             end
```

The final length is **547 bytes**. This replaces the previous 554-byte statement/tag. Track B must also use `gram/v0/empty-leaf`, 64-byte validator IDs in `g`, and the 64-byte keyless statement fields above. The `ProofVerifier` signature is unchanged:

```rust
pub trait ProofVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError>;
}
```

No Phase 4 work was started. KAT/conformance and deterministic tests do not establish ciphertext anonymity, proof soundness, or side-channel resistance; those open obligations remain as recorded in the Stage 0 specification.
