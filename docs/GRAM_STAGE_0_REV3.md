# Gram Stage 0 — Architecture & Planning Specification

## Revision 3 — Full Post-Quantum Shielded Pool

**Status:** Frozen normative Stage 0 blueprint, approved 25 December 2026. This is a documentation and planning artefact. It authorises no production code, mainnet launch, real-value asset or security claim beyond those explicitly qualified below.

**Scope of the freeze.** Revision 3 supersedes Revision 2 and preserves its resolved controls: Tier-T/Tier-M separation, the empirical proof-backend and hash-profile admission gate, non-circular note encryption, the `W = 2,000` anchor window with genesis clamping, inclusive `h <= valid_until` expiry, cumulative intra-block uniqueness overlays `N` and `K`, the non-circular pre-encryption transcript, and dated non-normative external evidence.

**Central honesty statement.** This is a shielded-pool design, not an achieved proof of a fully anonymous post-quantum cryptocurrency. FIPS 203 ML-KEM-1024 is an IND-CCA KEM; its ciphertext anonymity is not established by that definition or by this standard. RISC Zero's receipt is a zero-knowledge argument of execution, not automatically a non-malleable Signature of Knowledge, and its zero-knowledge and soundness claims remain unproved at the desired level. Tier-T places both theft resistance and conservation behind the roughly 85-bit quantum proof-soundness ceiling. Those are gates, not footnotes.

## Approval record — 25 December 2026

The five Section 7 decisions were approved as follows:

1. **Receiver anonymity under FIPS 203 ML-KEM — option (a), with option (b) reserved as a mandatory Tier-M gate.** Retain ML-KEM-1024 for a valueless Tier-T research pool under an explicit unproved ciphertext-anonymity assumption. Make no receiver-anonymity claim until that assumption is proved for the exact construction or replaced. A named anonymous KEM/PKE with a QROM anonymity proof and audited implementation remains mandatory before Tier-M.
2. **Proof-only authorization and the Tier-T theft tier — approved.** Remove transaction ML-DSA and external spend signatures. Accept that the approximately 85-bit Tier-T proof-soundness ceiling now covers both theft and inflation. Keep ML-DSA-87 only for fixed-validator consensus and authenticated validator P2P. Describe the construction as a message-bound proof of knowledge; do not call it an established Signature of Knowledge until simulation-extractability is proved.
3. **Fixed arity and dummy policy — approved.** Every transaction has exactly two inputs and two outputs. A dummy-input membership exception is permitted only through the canonical value predicate `v_i == 0`, never a prover-supplied flag. Always execute all 32 Merkle levels. Use fresh dummy secrets and valid fixed-format dummy ciphertexts. Public fees satisfy `1 <= fee <= 2^32 - 1`.
4. **Scanning and viewing keys — approved.** Use local trial decapsulation. Omit `A` from the pre-encryption transcript `T_j`; recover it from the encrypted plaintext and verify it through `C_j`. Support a shared scanning key across many addresses. Explicit local view keys may contain decryption and nullifier capability but never `sk_spend`.
5. **Budget and Phase 1 resumption — approved.** The 8 MiB hard block-byte cap takes precedence over the eight-transaction count cap when they conflict. Resolve the approximately 33 KB overlap between eight maximum-size transactions and 8 MiB from Phase 1 measured proof sizes; do not silently increase the cap. Phase 1 resumes only within the revised scope and evidence gates.

**Approved clarifications carried into this revision.**

- `valid_until` is inclusive: a transaction is valid in a block at height `h` only if `h <= valid_until`.
- The anchor window clamps at genesis: at height `h`, allowed canonical ancestor roots are heights `max(0, h - 2000) ..= h - 1`.
- `g` is a 64-byte immutable chain identifier derived from the pre-state genesis configuration, not the genesis block hash. Its construction appears in Section 3.1.
- The constant-work Merkle rule requires an unconditional leaf hash and all 32 levels, a non-short-circuiting final predicate, and Phase 1 evidence of identical real-versus-dummy RISC-V cycle counts.
- Section 3.4 refers to both input nullifiers, not four.
- The Merkle step starts from `H_leaf(g || C_i)`.
- The output witness does not include the unused `h_ek'_j`.

## Revision 2 to Revision 3 change and risk delta

| Change | Improvement | Stricter assumption or new obligation |
|---|---|---|
| **Remove transaction ML-DSA; prove spend authority inside the guest** | No on-chain spend public key or sender address. `ak = H_spend(g || sk_spend)` appears only in hidden address openings. One proof covers ownership, membership and value. | Authorization fails if the STARK is unsound. Tier-T's roughly 85-bit soundness ceiling now covers both theft and inflation. Message-bound proof of knowledge is the security target; simulation-extractability and non-malleability are not proved. |
| **Hide output addresses; trial-decapsulation scanning** | Outputs carry only commitment and ciphertext. No recipient address or public key is on-chain. | Receiver anonymity depends on ciphertext anonymity. Standard ML-KEM IND-CCA does not establish ANO-CCA or key privacy, and no final-FIPS anonymity proof was found in this review. This is a critical open obligation. |
| **Revise encryption transcript** | Omitting `A` from the KDF/AAD transcript lets a recipient derive the key before knowing which hidden address was used. `A` is still bound through `C`. | New transcript must be audited. The plaintext carries `A`; recipient recomputes `C`; `H_ct` remains post-encryption only. |
| **Fixed two-in/two-out with dummy notes** | Arity no longer directly distinguishes one-input sweeps and one-output payments. Dummy zero-value notes and ciphertexts enlarge indistinguishability sets. | Dummy bypass adds soundness surface. It must use the canonical value predicate only, always compute all Merkle work, require membership for positive values, use fresh dummy secrets and same-domain nullifiers. A positive minimum fee is needed because an all-dummy zero-fee no-op would otherwise be valid. |
| **Smaller transactions and new scan cost** | Non-proof transaction overhead falls from about 18.8 KB to about 4.1 KB. | Wallets must scan every output locally. A single scanning key is practical; per-address KEM keys multiply cost. Eight 1 MiB proofs plus overhead exceed 8 MiB; the approved byte cap takes precedence and Phase 1 must rebaseline. |
| **Leaner leakage and transparent genesis** | No public address graph or transaction signer. Amounts and addresses are hidden; arity is fixed. | Transaction grouping, public fees, aggregate supply, timing, IP metadata, genesis allocations and sender-recipient collusion leak. The first conversion of a public genesis allocation is not private. |
| **Proof-byte malleability and removal of transaction signatures** | Effect identity can exclude proof bytes; a re-proved receipt for the same effect is harmless. | Any proof that changes a public field must be impossible. Receipt metadata and non-canonical encodings need strict rejection. Anonymous invalid-proof flooding has no accountable payer; fees and rate limits are not economic security. |
| **Audit pack** | Adds theft-by-proof-forgery, dummy soundness and uniformity, KEM anonymity, proof malleability, unlinkability and no-signature DoS to the register. | Tier-M needs an anonymous KEM or proof, 128-bit proof soundness, extraction and non-malleability, a full composition proof and audited implementation. |

## 1. Threat Model, Security Goals & Explicit Non-Goals

### 1.1 Parties and trust boundaries

A full node holds finalized tree state, the last 2,000 canonical roots, the spent-nullifier set, all historical commitments, cumulative burned value, genesis supply and the mempool. A wallet holds a seed, local proving capability, spend, nullifier and KEM secrets, and decrypted note openings. The prover runs locally and sees the witness. Validators see only public transactions and proofs. There is no trusted setup.

The value domain is one native asset with integer atomic units. The genesis configuration fixes the entire supply. There is no subsidy or mint transaction after genesis. Fees are public and burned. Every accepted transaction has exactly two inputs and two outputs after this revision.

### 1.2 Adversaries

- **Classical PPT and quantum polynomial-time (QPT) adversaries.** The adversary sees all public state, adaptively chooses transactions and scheduling, and may be a malicious sender, recipient, prover or validator. In the QPT case it has Shor, Grover and quantum collision search. No Gram assumption is elliptic-curve, pairing, discrete-log or factoring based. Lattice and hash assumptions remain. Shor does not directly break them; Grover and BHT reduce their effective attack budgets.
- **Byzantine and network adversaries.** At most `f = 1` of `n = 4` validators is Byzantine. The adversary may delay, drop, reorder, duplicate and equivocate. Safety is unconditional below the corruption bound; liveness requires at least three correct validators after global stabilisation.
- **Harvest-now-decrypt-later (HNDL) adversaries.** They record the complete chain, ciphertexts and proofs for 20 years, then obtain a CRQC. They may also later compromise a recipient's static KEM decapsulation key. They do not obtain an honest recipient's `sk_spend`.
- **Colluding senders and recipients.** A sender learns its recipient's address bundle and the amount it sends. A recipient learns its own payments. They can deliberately disclose or correlate. Payments sharing one address, or known to the same colluding parties, can be linked. This is outside the cryptographic anonymity claim.
- **Prover-host or endpoint compromise.** A remote or compromised proving environment sees the full witness. Local proving is required.

### 1.3 Separated security properties

| Property | Required claim | Basis | Tier-T qualification |
|---|---|---|---|
| **Amount hiding** | Outsiders without recipient secrets cannot distinguish admissible hidden value assignments with the same public skeleton, fees, counts and totals. | SHA-512 hiding with 256-bit salts, AES-256-GCM, proof witness hiding. | Design target at least 128-bit PQ for the hiding layers. End-to-end proof HVZK is unproved. |
| **No inflation** | Accepted state cannot make unspent value exceed `genesis_supply - burned`. | STARK soundness, exact integer conservation, positive-input membership, SHA-512 commitment binding, spent set. | Roughly 85-bit PQ BHT collision ceiling and a vendor-claimed 96–99-bit classical target. No 128-bit PQ claim. |
| **Spend authorization** | No accepted positive-value spend exists without an input address's `sk_spend`, `nk` and opening. | Message-bound proof of knowledge in the guest, `ak`/`nfpk`/`A` opening, deterministic nullifier, spent set. | The proof is the sole theft barrier. The same roughly 85-bit ceiling covers theft and inflation. There is no external ML-DSA ownership barrier. |
| **Sender unlinkability** | No public transaction field identifies the spender key or address, and a spend reveals no public mapping to the consumed commitment. | Hidden address and keys, nullifier PRF, zero knowledge. | Conditional on backend ZK and on timing/network metadata not linking the submitter. |
| **Receiver unlinkability** | A ciphertext and commitment do not identify the recipient address or KEM key. | Hidden `A`, ML-KEM ciphertext anonymity (ANO-CCA/key privacy), AEAD. | **Not established for FIPS 203 ML-KEM-1024.** This is a critical open obligation. |
| **Transaction-graph unlinkability** | Inputs are not publicly linked to consumed commitments; outputs are not publicly linked to recipient addresses across transactions. | Nullifier PRF, randomized commitments, hidden addresses, ZK, KEM anonymity, fixed arity. | Inputs and outputs in one transaction remain visibly grouped. Metadata and traffic analysis remain. Receiver anonymity is unproved. |
| **Double-spend resistance** | Each input nullifier is accepted once. | Deterministic PRF, spent set and cumulative block overlay. | Dummy nullifiers follow the same rule; a collision can harm liveness but cannot create value. |

The amount-hiding game includes the leakage function in Section 1.5. It gives the adversary addresses that were disclosed to it, fees, graph grouping, known genesis values, total supply and public linear flow equations. If public equations uniquely determine an amount, that amount is public despite a hiding commitment. A game that omits this leakage is invalid.

### 1.4 Proof-only authorization, terminology and theft tier

The guest proves existence of a coherent secret tuple yielding each input's hidden address and note, plus its value and membership. This is a **message-bound NIZK proof of knowledge**. It is not a conventional public-key signature, gives no non-repudiation and reveals no signer identity. Calling it a “Signature of Knowledge” would additionally require proof of knowledge soundness and, for the usual non-malleability promise, simulation-extractability or simulation-soundness. The candidate backend has no such published proof. The ledger's minimal target is soundness plus full statement binding, but that weaker composition also remains to be proved. This is `[AUDIT RISK / OPEN PROOF OBLIGATION]`.

In Revision 2, an external ML-DSA signature remained an ownership barrier if the STARK broke. Revision 3 removes that barrier. A Tier-T soundness break can now spend arbitrary notes without a signer and mint value. ML-DSA-87 still protects validator votes and authenticated validator links; it does not protect user funds.

### 1.5 Privacy leakage, genesis boundary and HNDL

Subject to all open proof obligations, the design hides note values and openings, spend and recipient public keys and addresses, the mapping from a spent nullifier to an earlier commitment, and recipient identity in a ciphertext only if KEM anonymity holds.

It does **not** hide the grouping of the two inputs and two outputs of one transaction, public fee, exact fixed arity, transaction counts, timing, block propagation, IP or peer metadata, the fact that a nullifier is spent, aggregate supply or burned total, anonymity-set growth, what a sender or recipient discloses, or correlations from address reuse among colluding senders. Fixed arity removes an arity signal; it does not remove these leaks. A remote prover sees the witness and must not be used.

**Genesis boundary.** Genesis supply and initial note openings are public. Public allocations reveal their initial owners and amounts. The first conversion of a public allocation reveals the initiating party and its public input value. Splitting the remainder into shielded outputs may hide the split, but it does not give the coins a private origin. Sender and receiver anonymity begin only as shielded notes accumulate sufficient churn. Dummy outputs add no value to the anonymity set. Public total supply and burn constrain hidden values.

**HNDL.** Under SHA-512 and ML-KEM-1024 confidentiality assumptions, a recorded commitment remains hidden and a recorded ciphertext remains confidential against generic Shor/Grover attacks at the stated targets. Static recipient keys give no forward secrecy. A later compromise of a recipient's `dk_kem` decrypts old recorded ciphertexts to that scanning key. A new mathematical break of ML-KEM invalidates both confidentiality and any unproved ciphertext anonymity. Proof-witness secrecy depends on backend HVZK, which is unproved. Fresh receiving keys limit cross-address damage but do not give post-compromise security for ciphertexts already addressed to the compromised key.

### 1.6 Concrete security targets

**Tier-T, the experimental testnet profile.** Design targets are at least 128 classical bits and 128-bit post-quantum for independent hashing, salt and encryption layers, plus NIST category 5 ML-DSA-87 for validators. Proof soundness is limited by roughly 85-bit quantum BHT collision security on 256-bit backend commitments. No receiver-anonymity or proof-non-malleability claim is allowed until their open obligations close. Tier-T is valueless. It may be used only for research and test coins.

**Tier-M, the mandatory mainnet-candidate profile.** Each security-critical proof commitment and transcript has at least 384 bits of collision-relevant state. Independent analysis establishes at least 128-bit PCS/proximity and QROM Fiat-Shamir security; zero knowledge has a published simulator; authorization has a proved message-bound proof-of-knowledge/extraction argument, with simulation-extractability where the claimed non-malleability requires it; an anonymous KEM or a proof for the exact KEM parameter set is accepted; the exact implementation is audited. A 384-bit application hash alone does not meet Tier-M.

For an `n`-bit ideal hash, Grover preimage costs about `2^(n/2)`, while generic BHT collision search costs about `2^(n/3)` with a large quantumly accessible table. A 256-bit proof commitment therefore caps quantum collision security near 85 bits. SHA-512 has roughly 170-bit quantum collision security and 256-bit quantum preimage security. A 256-bit secret has roughly 128-bit Grover preimage security. BLAKE3-512 has only a 256-bit internal chaining value and is not a 512-bit collision-resistant application hash.

### 1.7 Non-goals

No anonymity against a global network or timing observer; no hidden intra-transaction grouping; no confidential fee, supply, genesis or distribution; no guarantee against sender-recipient collusion; no proof non-malleability/non-repudiation claim; no accountable anonymous anti-DoS economics; no on-chain viewing-key registry; no smart contracts, dynamic validator set, PoS, bridge or hardware-wallet claim; no security against future mathematical breaks of ML-KEM, ML-DSA or SHA-512.

## 2. Architectural Trade-Off Analysis & Selection

### 2.1 Proof backend comparison

Planning ranges are not measurements. The comparison was assessed on 25 December 2026 and is revalidated in Phase 1.

| Option | Assumptions and audit status | Size/time planning envelope | Zero-knowledge subtlety | Custom-cryptography risk |
|---|---|---|---|---|
| **Bespoke hash-STARK AIR**, Plonky3/Stwo-style | FRI/hash; toolkits partly audited; a new Gram AIR is not audited. | Roughly 50–500 KB; seconds to minutes proving; roughly 1–30 ms verify; substantial circuit work. | Hiding PCS is not end-to-end ZK. Plonky3 has reported unmasked LogUp terminal leakage; Stwo documents no ZK guarantee. | High: AIR, lookups, masking and transcript are custom. |
| **RISC Zero pure-STARK zkVM, candidate** | FRI plus hash; hash-based recursion; intended HVZK. No published mathematical ZK proof or current independent audit of the candidate release was found. | Roughly 250 KB–1 MiB; minutes locally; target at most 100 ms single-core verify. | Backend trace padding and recursion masking; succinct receipts avoid composite length leakage. | Medium for proof machinery; the guest is custom. |
| **WHIR/ZK-WHIR** | PCS/IOP, not a zkVM; recent HVZK preprint; limited review. | Roughly 50–300 KB research projections. | Requires separately reviewed HVZK PIOP, wide hiding commitments and lookup masking. | High for near-term testnet; Tier-M research candidate. |
| **Lattice confidential transactions** | MSIS/MLWE; no mature audited general implementation; active research. | Potentially compact, workload-specific. | Native lattice ZK; norm and extraction obligations. | Very high for a small team. |
| **Selected modular architecture** | SHA-512, candidate pure-STARK zkVM, ML-KEM-1024/AES-256-GCM, ML-DSA-87 only at validator/P2P boundaries, fixed-validator BFT. | Candidate zkVM proof plus 4,109 bytes non-proof transaction overhead. | Proof hides ownership and notes. User authorization is proof-only; no on-chain signing key. | Lowest total new-cryptography surface for the revised scope. |

At review time, SP1 was rejected: its native STARK receipts were documented as not zero-knowledge, and its Hypercube memory argument was reported to rely on elliptic-curve discrete-log hardness; its ZK paths use a classical trusted-setup wrapper. WHIR is not a delivered audited PQ zkVM. Lattice CT is not an audited product. These are dated findings and must be rechecked against upstream evidence before code freeze.

The Revision 3 selection is **RISC Zero's pure-STARK zkVM under the same empirical release and hash-profile admission gate**, with no Groth16, BN254, pairing or elliptic-curve recursion. Do not freeze “SHA-256 everywhere” yet. The manifest must record for every proof commitment and challenge object whether SHA-256, Poseidon2 or another hash is used, its width and its security accounting. Application hashes use SHA-512. A mixed profile is allowed only if each alternative object is named and audited. No silent fallback is permitted. Updating the backend or hash changes receipt parameters and is a hard fork.

### 2.2 Why authorization moved into the proof

Moving user authority inside the proof removes the public signer key and signature, reduces the transaction by thousands of bytes and removes the public link between an authorization and a person. The cost is severe: soundness of the proof is now simultaneously the anti-inflation and anti-theft boundary, and zero knowledge of the proof is now necessary for sender privacy. This is accepted only for valueless Tier-T research and is a mainnet gate.

### 2.3 Why an anonymous KEM is an unresolved dependency

ML-KEM-1024's standardized IND-CCA property hides the shared secret from an adversary without the decapsulation key. It does not state that a ciphertext is indistinguishable between ciphertexts for two chosen encapsulation keys. Receiver anonymity needs an ANO-CCA/IK-CCA-style game. Round-3 Kyber anonymity analyses do not automatically transfer to the final FIPS 203 transform and parameter changes. No published proof for the final FIPS 203 transform was found in this review; absence of a proof is not proof of impossibility, and an attack is not asserted. The candidate is retained only under an explicit unproved assumption for Tier-T research. Tier-M requires a proof for the exact parameter set or a reviewed anonymous KEM/PKE replacement. This is a compatibility-changing decision, not a drop-in optimization.

### 2.4 Fixed arity, dummies and limits

Fixed two-input/two-output transactions remove direct arity leakage. Zero-value notes and valid dummy ciphertexts enlarge indistinguishability sets, but fixed arity does not mix funds. Public fees, transaction grouping, timing, IP and genesis remain. A minimum positive fee is needed so that an all-dummy, zero-fee no-op with two zero outputs is not valid and cannot grow state for free. These rules are not perfect privacy and are not mainnet economic security.

## 3. Formal Cryptographic Specification

### 3.1 Notation, chain identifier, hashing and codec

`H_tau(m)` is domain-separated SHA-512 with a unique ASCII tag `tau`: `SHA-512(ASCII(tau) || 0x00 || m)`. `PRF_tau(K,m) = HMAC-SHA-512(K, ASCII(tau) || 0x00 || m)`. Fields are canonical, typed, length-delimited and unsigned little-endian in wire and transcript encodings. No floating point is used. HKDF-SHA-512 follows RFC 5869 with distinct info strings. The Gram codec rejects unknown tags or versions, non-minimal lengths, duplicate fields and trailing bytes. RPC JSON never enters a consensus hash.

**Chain identifier `g`.** `g` is the 64-byte immutable chain ID computed from the pre-state genesis configuration, before any genesis address, note commitment, empty-leaf value or genesis block hash is formed:

`g = H_chainid(protocol_version || network_label || genesis_validator_pubkeys || genesis_nonce)`.

`protocol_version` is an unsigned canonical version field, `network_label` is a canonical length-delimited label, `genesis_validator_pubkeys` is the ordered fixed four-validator list of ML-DSA-87 public keys, and `genesis_nonce` is a 32-byte public genesis value. The encoding is unambiguous, so no two different tuples share a byte string. `H_chainid` uses its own versioned tag and returns 64 bytes. All genesis addresses, note commitments, empty-leaf values, domain-separated signatures, nullifiers, proofs and transaction identifiers derive from this `g`.

**Genesis block hash is distinct.** The genesis block hash, written `h_gen` when a symbol is needed, is computed after the genesis state and addresses exist. It is never substituted for `g` in a domain, address, commitment, empty-leaf, note, nullifier, approval, or transcript formula. The chain ID is pre-state configuration, not a hash of the resulting block.

**Other hashing rules.** Application binding uses SHA-512 or HMAC-SHA-512 as specified, never a 256-bit application digest and never BLAKE3 XOF. SHA-256 or another backend hash may appear only in the accepted proof-system transcript manifest. Proof transcript and commitment hash widths are subject to the Tier-T and Tier-M accounting in Section 1.6. Backend Fiat-Shamir QROM security is unproved.

### 3.2 Keys, hidden addresses and spend authority

A 256-bit wallet seed expands by HKDF into independent key domains. An address has:

- spend secret `sk_spend` (256 bits), with domain-separated public commitment `ak = H_spend(g || sk_spend)` (64 bytes);
- nullifier secret `nk` (256 bits), with `nfpk = H_nfpk(g || nk)` (64 bytes);
- ML-KEM-1024 key pair `(dk_kem, ek_kem)` and `h_ek = H_ek(g || ek_kem)` (64 bytes);
- shielded address `A = H_addr(g || ak || nfpk || h_ek)` (64 bytes).

The address bundle given to a sender is `(ak, nfpk, h_ek, ek_kem, A)`. The recipient additionally holds `(sk_spend, nk, dk_kem)`. `A`, `ak`, `nfpk`, `h_ek`, `ek_kem`, `sk_spend` and `nk` are never public transaction fields. No h_pk or user ML-DSA key exists in the spend path. `A` is a hiding hash commitment, not a public key on the ledger.

Authority is proved, not verified from a public key. For each input the guest proves knowledge of one coherent `(sk_spend, nk, h_ek)` satisfying `ak = H_spend(g || sk_spend)`, `nfpk = H_nfpk(g || nk)` and the exact `A` in the input commitment. The verifier learns neither `A` nor those keys. Raw KEM public keys are not hashed inside the guest; `h_ek` is the only KEM-key fingerprint in the relation. Its match to raw `ek_kem` is checked by the recipient against its bundle. It has no consensus authorization role.

Key derivation uses distinct HKDF fields and versioned tags. A key used for one purpose must not be reused for another. Validator ML-DSA keys are derived outside wallet address derivation and never overlap with `sk_spend`, `nk` or `dk_kem`.

### 3.3 Notes, commitments and the Merkle tree

A note is `(version=0, asset=0, value_u64, A, rho, rcm)` with independent uniform 256-bit `rho` and `rcm` generated by an honest sender.

`C = H_note(g || version_u8 || asset_u16 || value_u64le || A || rho || rcm)` (64 bytes).

The value is represented only by this fixed-width encoding. There is no group commitment, range-proof decomposition or modular value arithmetic. The commitment is hiding through secret salts and binding through SHA-512; it is not an information-theoretic commitment.

The tree is append-only with depth `D = 32`. A real leaf is `H_leaf(g || C)`. Empty-leaf values are derived from `g` with a level-specific domain; internal nodes are `N_d = H_node(g || d_u8 || left || right)`, preventing cross-level and cross-tree substitution. Capacity is `2^32` leaves; a full tree rejects further insertion. Each commitment `C` is inserted at most once in history, including after it is spent. Current tree root is in state. Nodes retain the last `W = 2,000` canonical finalized roots. A spend anchor must equal one of those roots. For block height `h`, the allowed canonical heights are `max(0, h - 2000) ..= h - 1`; this clamps at genesis. Orphan-branch roots are never retained. A transaction is valid only if `h <= valid_until`, inclusive. Both are deterministic node checks; the statement binds anchor and expiry so neither can be changed after proof generation.

### 3.4 Nullifiers, spent set and intra-transaction uniqueness

`nf = HMAC-SHA-512(nk, ASCII("gram/v0/nf") || 0x00 || g || C)` (64 bytes).

The nullifier binds the full commitment, so reusing a recipient's `rho` cannot create two different notes with the same nullifier. Real and dummy inputs use the same formula and domain. A dummy input's commitment is not in the tree but is a valid value-zero opening; its nullifier is indistinguishable in distribution from a real nullifier. Global duplicate commitments are rejected.

The node requires **both input nullifiers** of a transaction to be pairwise distinct, absent from the parent spent set, and absent from all earlier transactions in the same block. The two output commitments must be pairwise distinct, globally new, and absent from all earlier outputs in the block. The spent set persists. A spent dummy nullifier is stored exactly like a spent real nullifier. A PRF collision can at worst destroy spendability; it cannot create value.

### 3.5 State and fixed-arity transaction

State is `(height, parent_hash, tree, root_history[2000], all_commitments, spent_set, burned_u128, genesis_supply)`. Genesis fixes initial commitments, public openings and public values. There is no coinbase, block subsidy or mint transaction after genesis. All fees are burned.

A transaction has exactly **two ordered inputs and two ordered outputs**. Its canonical public fields are:

- `version` (u8), `g` (64 bytes), `anchor_root` (64 bytes), `valid_until` (u64), `fee` (u64);
- exactly two nullifiers `(nf_1, nf_2)`, each 64 bytes;
- exactly two outputs `(C_j, ct_j)` for `j in {1,2}`, with `C_j` 64 bytes;
- one canonical proof receipt.

No user public keys, input addresses, output addresses, signatures, variable input/output counts, optional memo lengths or extra fields are permitted. `fee` is public, burned, and satisfies `1 <= fee <= 2^32 - 1`. The positive lower bound prevents an all-dummy zero-fee no-op from being a valid transaction. Relay policy may require a higher fee.

`ct_j = (ct_kem,j, nonce_j, ct_aead,j)` is the complete ciphertext. The proof journal is the canonical public statement

`(g, version, anchor_root, valid_until, fee, nf_1, nf_2, C_1, Hct_1, C_2, Hct_2)`,

where `Hct_j = H_ct(g || j_u8 || ct_j)` is computed only after encryption of output `j`. No address, input commitment, value, `ak`, `nfpk`, or plaintext is in the journal. The journal is bound to the proof image and verifier parameters. The node recomputes every field from the decoded transaction and compares the full journal.

### 3.6 Proof-only authorization, transaction identity and proof-byte malleability

There is no transaction signature. Authorization is the existence of a valid proof for the statement and an opening of each input as a real or dummy note under the rules in Section 3.7. The statement binds anchor, expiry, fee, both nullifiers, both output commitments and both post-encryption ciphertext hashes. Changing any of those fields requires a new proof.

Define the effect identifier independently of proof bytes:

`txid = H_txid(g || version || anchor_root || valid_until || fee || nf_1 || nf_2 || C_1 || ct_1 || C_2 || ct_2)`.

The full transaction includes the proof. Blocks commit the canonical full transaction bytes, not merely `txid`. Mempool deduplication and the state effect use `txid` and nullifiers. A different proof for the same statement has the same `txid` and no second ledger effect because nullifiers are the state key.

**Proof-byte malleability analysis.** An attacker may alter an accepted proof's bytes only in a way that either (a) fails the strict canonical receipt parser, or (b) yields another valid proof for exactly the same statement. In case (b), `txid`, nullifiers, outputs and state transition are unchanged; there is no second spend. Re-proving a statement, which can occur because proof randomness changes proof bytes, is harmless for the same reason. Receipt metadata, declared SDK versions and other unauthenticated envelope fields must not select verifier parameters. The verifier pins exact image ID, receipt-system parameters, hash suite and verifier context, and checks the complete journal. A transformation that changes any public field and still verifies would be a statement-binding or soundness failure of the proof system, not harmless proof-byte malleability. The ledger relies on soundness and complete statement binding. The stronger non-malleable “Signature of Knowledge” property requires simulation-extractability/simulation-soundness and is not claimed. All receipts are canonical, succinct and non-Groth16, handled by one canonical decoder.

### 3.7 Unified guest relation, dummy inputs and constant-work Merkle proof

For each ordered input `i in {1,2}`, the witness is one coherent tuple

`(v_i, rho_i, rcm_i, A_i, ak_i, sk_i, nk_i, h_ek_i, path_i, index_i)`.

All uses of `v_i`, `A_i`, `C_i`, `sk_i`, `nk_i` and the path refer to the same tuple. The guest checks:

1. `ak_i = H_spend(g || sk_i)`.
2. `nfpk_i = H_nfpk(g || nk_i)`.
3. `A_i = H_addr(g || ak_i || nfpk_i || h_ek_i)`.
4. `C_i = H_note(g, 0, 0, v_i, A_i, rho_i, rcm_i)`.
5. Compute `L_i = H_leaf(g || C_i)` unconditionally. Then compute all 32 Merkle levels unconditionally using `path_i` and `index_i`, obtaining `root_i`. Do not branch around the leaf hash, the 32 hashes, or any level. The final acceptance predicate must be non-short-circuiting, for example a bitwise predicate `ok_i = (v_i == 0) | (root_i == anchor_root)`, and must prevent LLVM from sinking the path computation into the value-zero branch (a compiler barrier such as `core::hint::black_box` on the root or predicate may be required). An `if v_i == 0 { skip path } else { compute path }` construction is forbidden. Accept input `i` only if `ok_i` is true. A real zero-value note still executes the whole path.
6. `nf_i = HMAC-SHA-512(nk_i, ASCII("gram/v0/nf") || 0x00 || g || C_i)`.

For each ordered output `j`, the witness is `(v'_j, A'_j, rho'_j, rcm'_j)`. There is no `h_ek'_j` in the output witness: the output address `A'_j` already commits to it and the ciphertext is not proved to encrypt the opening. The guest checks

`C'_j = H_note(g, 0, 0, v'_j, A'_j, rho'_j, rcm'_j)`.

Then, with canonical `u64` decodings and checked integer arithmetic, the guest checks

`v_1 + v_2 = v'_1 + v'_2 + fee`.

There is **no prover-supplied dummy flag**. The only bypass is the canonical value predicate `v_i == 0`. The same `v_i` used in the opening and sum determines the predicate. If `v_i > 0`, the computed root must equal the anchor; if `v_i == 0`, the input contributes zero even if its path root is unrelated to the tree. The guest must perform identical Merkle work for both cases; the final predicate alone may depend on the value. Phase 1 must compile the real guest and verify identical RISC-V instruction/cycle counts for a real positive input and a value-zero dummy witness. If compiler optimisation sinks or eliminates work, the author must change the code or barrier until counts match. A published succinct-receipt property alone is not accepted as proof of this uniformity.

**Dummy input construction.** When the wallet has fewer than two real inputs, it generates fresh independent `sk_d`, `nk_d`, `rho_d`, `rcm_d` and a valid `h_ek_d`, then builds a valid zero-value commitment `C_d = H_note(g, 0, 0, 0, A_d, rho_d, rcm_d)` for the corresponding `A_d`. It may discard the resulting spend/decryption secrets. `C_d` is not inserted into the tree. The ordinary nullifier `nf_d = HMAC-SHA-512(nk_d, DST_nf || g || C_d)` is used. Dummy secrets are fresh per transaction; reusing a dummy nullifier is rejected by the spent set. The proof still proves the full address/authority opening and the value-zero commitment; only membership is unnecessary at zero value. Dummy nullifiers are HMAC outputs of fresh random `nk_d` and distinct commitments in the same domain as real nullifiers, so the public values have the same PRF distribution. A collision with a real note requires a 512-bit HMAC collision or knowledge of the owner's secrets. An honest wallet never sets `C_d` to a positive-value real note; coherent opening would fail because that C does not open with `v=0`.

**Dummy output construction.** A zero-valued output is a normal commitment inserted into the tree. It may go to the sender's own address or to a freshly generated throwaway address whose secrets are discarded. It is encrypted under a valid fresh ML-KEM-1024 encapsulation and AEAD with the same fixed format and length as a real output. The public cannot distinguish a zero dummy output from a real output. A malicious sender may create garbage ciphertext, but consensus does not accept extra value from it.

**Soundness lemma for dummies.** For each input, either `v_i = 0`, contributing nothing to the sum, or the positive-value branch requires `root_i = anchor_root`. Every positive input therefore opens a commitment in the canonical tree. Coherent openings, exact integer conservation and the fact that every transaction has `fee >= 1` imply that an all-dummy transaction cannot balance. Only outputs from valid spends are inserted. The no-inflation induction follows. This is a specification proof sketch. It becomes a theorem only after the compiled guest is shown to implement this relation and the proof backend is shown sound; both remain open obligations.

### 3.8 Conservation, no-wrap and double-spend

Every `v_i` and `v'_j` is decoded from exactly eight bytes as an unsigned 64-bit integer. No negative or fractional value can be encoded. The sum uses at least `u128` with checked addition and subtraction. With at most two inputs, two outputs and `fee <= 2^32 - 1`, every intermediate fits. There is no modulo-field arithmetic, wrap or field-element round trip. A carry cannot satisfy the integer equation.

Let `G` be the public sum of genesis note values and `B` the cumulative public burn. Initially unspent value is `G` and `B = 0`. Every accepted transaction removes input value `V=sum(v_i)`, creates output value `sum(v'_j)=V-fee`, and increments `B` by `fee`. Dummy inputs add zero; dummy outputs carry zero. Every positive input has passed membership; every note is inserted at most once and every nullifier is spent once. By induction, total unspent value is `G - B`, apart from zero-value notes. There is no mint transaction, invalid anchor cannot open a non-canonical note, and the absence of a spend signature does not allow theft unless the proof of knowledge is forged. A deterministic nullifier and the cumulative spent overlay prevent double spending. A PRF collision can at most make a note unspendable. A commitment collision breaks SHA-512 binding. A proof forgery breaks backend soundness.

### 3.9 Zero knowledge, sender anonymity and unlinkability

The proof must hide the complete witness: `sk_spend`, `nk`, every `A`, note openings, values, Merkle paths and which inputs are dummy. This requires the candidate zkVM's explicit zero-knowledge and hiding-commitment configuration, random padding of witness-bearing traces, protected lookup/permutation terminals, local proving and succinct receipts. No Gram-defined masking or Fiat-Shamir transform is used. The candidate backend has no published formal ZK simulator proof; this is `[AUDIT RISK / OPEN PROOF OBLIGATION]`.

Zero knowledge of the proof is necessary but not sufficient for unlinkability. Sender unlinkability additionally needs the nullifier to reveal no commitment mapping and the proof to hide all identities. Receiver unlinkability additionally needs KEM ciphertext anonymity. Transaction graph unlinkability is a game over all notes consistent with the public view, not a property of one proof. The game must include the leakage in Section 1.5 and quantify over adaptive QPT adversaries. Fixed arity and dummies enlarge the set only when dummy distributions match real ones. A perfect proof on an unproved anonymous KEM does not establish recipient privacy.

### 3.10 Non-circular hidden-address encryption and trial scanning

#### Transcript and encryption

Revision 2's transcript containing `A` remains non-circular without publishing `A`, because the honest recipient knows its own `A`; it requires trying candidate addresses before KDF. Revision 3 uses the scan-friendlier transcript that binds `A` through `C`:

`T_j = H_ctpre(g || version || j_u8 || C_j || h_ek || ct_kem,j || nonce_j)`.

`T_j` contains only values known before encryption. It does not contain `ct_aead`, its tag, or `Hct_j`. `C_j` commits to `A_j`; `h_ek` is the recipient KEM-key prehash. Encryption proceeds as follows:

1. Fresh ML-KEM-1024 encapsulation to the resolved `ek_kem` produces `(ss, ct_kem)`.
2. Choose a fresh uniform 96-bit `nonce`. Define `T_j` above.
3. Derive `K_j = HKDF-SHA-512(ss, salt=T_j, info="gram/v0/note-key" || g)` to 32 bytes.
4. Build a fixed 256-byte padded plaintext: version, asset, value, `A_j`, `rho`, `rcm`, zero padding. It never contains `nk`, `sk_spend`, a seed or a signing secret.
5. Set `ct_aead,j = AES-256-GCM.Enc(K_j, nonce, plaintext, AAD=T_j)`.
6. Only after the tag exists form `ct_j = (ct_kem, nonce, ct_aead,j)` and compute `Hct_j = H_ct(g || j_u8 || ct_j)`.

`Hct_j` never enters key derivation, nonce selection or AAD. The nonce is retained for independent defence if KEM encapsulation randomness repeats; it costs 12 bytes and is included in `T_j`. A random nonce does not hide the plaintext by itself. The 128-bit AEAD tag is not a consensus proof of correct encryption.

#### Recipient trial-decapsulation algorithm

A wallet maintains one or more local scanning contexts. A context includes `dk_kem`, `ek_kem`, `h_ek`, one or more `(ak, nfpk, A)` address records, and `sk_spend`/`nk` only if spending or nullifier tracking is enabled. A context may share one KEM scanning key across many address records.

For each new on-chain output `(C_j, ct_j)` at position `j`, for each candidate scanning context:

1. Require canonical fixed lengths for `ct_kem`, `nonce` and `ct_aead`; reject malformed length consistently. Run ML-KEM-1024 decapsulation with implicit rejection in constant time, obtaining a 32-byte `ss`. A decapsulation implementation error on a malformed ciphertext is treated as a uniform failure and must not reveal a per-key oracle.
2. Compute `T'_j = H_ctpre(g || version || j_u8 || C_j || h_ek || ct_kem || nonce)`, `K'_j = HKDF(ss, salt=T'_j, info="gram/v0/note-key" || g)`, and attempt AES-256-GCM decryption with `AAD = T'_j`. On tag failure, continue to the next output or context.
3. On tag success, require exactly 256 bytes, a valid version and asset, and all padding bytes zero. Parse `(A, value, rho, rcm)`. Verify that `A` is one of the wallet's address records for that scanning context (or derive it from the shipped `ak`, `nfpk`, `h_ek`). Recompute `C'' = H_note(g, version, asset, value, A, rho, rcm)` and require `C'' == C_j`. Also verify `h_ek = H_ek(g || ek_kem)` for the context.
4. If the context includes `nk`, derive `nf` and mark the note spent or unspent from the public spent set. Store the opening securely. A scanning context with only `dk_kem` can recognize and decrypt the note but cannot derive its nullifier without `nk`.
5. A wrong key returns an implicit-rejection secret and the AEAD fails with overwhelming probability. Tag success plus the address/commitment check is the acceptance condition. The 128-bit tag is a scanning filter and is not a consensus verification of the opening.

A single `h_ek` scanning key shared across many spend addresses allows one decapsulation and KDF per output per context; the address is recovered from the decrypted plaintext. Distinct KEM keys per address multiply work. The wallet must not expose to a sender or RPC peer whether a particular key decrypted an output.

#### Ciphertext anonymity (`IK-CCA`, ANO-CCA)

ML-KEM-1024's IND-CCA property concerns shared-secret indistinguishability. It does not state that a ciphertext hides which encapsulation key produced it. Receiver anonymity requires an ANO-CCA/key-privacy property, ideally with a QROM proof for the exact KEM and FO transform. No proof for final FIPS 203 ML-KEM was found in this review. Round-3 Kyber anonymity proofs do not automatically apply after the FIPS 203 changes. Leaving `ek_kem` off-chain is not a proof. The receiver-unlinkability claim is therefore **conditional on an unproved assumption for Tier-T research and blocked for Tier-M**. This is `[AUDIT RISK / OPEN PROOF OBLIGATION]`.

Trial decapsulation side channels are local but real. Use constant-time decapsulation and AES-GCM paths, implicit rejection, uniform error behavior and no per-key success timing in wallet RPC. A remote scanning service or an unauthenticated “is this mine?” oracle can reveal association. The public observer does not get the recipient tag.

#### Viewing keys and capability separation

A full incoming view key may contain `(ak, nfpk, h_ek, dk_kem, nk)` for an address scope. It never contains `sk_spend`. With `dk_kem` it decrypts and recognizes incoming notes; with `nk` it derives their nullifiers and can see when they are spent. `dk_kem` alone reveals incoming notes and amounts but not nullifier linkage. `nk` alone with known `C` permits nullifier computation without decryption. The view key can therefore destroy privacy or enable monitoring, but under proof soundness it cannot create a spend proof without `sk_spend`. Spending needs `sk_spend`, `nk` and the known opening data; `dk_kem` is needed to recover the note, not to prove a spend once the opening is stored. View keys are explicit local artefacts, not on-chain data, and their compromise is a privacy loss, not a theft path.

### 3.11 Fiat-Shamir and domain separation

Gram defines no custom Fiat-Shamir transform. The verifier derives challenges from the backend transcript after commitments, absorbs the complete canonical journal, verifier identity and receipt-system parameters. Applications use unique versioned tags that include `g`. No domain uses `h_gen` in place of `g`. A receipt for another image ID, journal, chain ID, hash profile or truncated statement must be rejected. Pinned verifier parameters, not unauthenticated receipt metadata, select the verifier. The backend's QROM soundness and knowledge-extraction properties are unproved.

### 3.12 Side channels, randomness and proving hygiene

Validator signing, KEM decapsulation and key derivation use approved constant-time libraries. Implicit rejection must be uniform. `sk_spend`, `nk`, dummy secrets, salts, nonces, KEM randomness and proof masks use independent OS CSPRNG calls. Reusing a fixed dummy nullifier is invalid; reusing a fixed dummy address or ciphertext can link transactions. A dummy input witness is generated afresh for every transaction. Guest arithmetic is checked integer arithmetic with no floats or Gaussian sampling. Proof generation and scanning are local. The wallet must not expose whether a key matched an output through RPC success, logs or timing. Proof and scan timings are metadata risks outside the consensus transcript. The exact proof stack, image ID, verifier context and hash suite are pinned; any upgrade invalidates receipts and is a hard fork.

## 4. Consensus, Networking & Layer-1 Systems Budget

### 4.1 Consensus and validator authentication

Retain a fixed four-validator Tendermint-style PQ BFT: `n = 4`, `f = 1`, quorum three. Validators are identified by ML-DSA-87 public keys whose hashes are fixed in genesis. Transaction authority uses no ML-DSA. Consensus votes, proposals and authenticated validator-to-validator peer envelopes use ML-DSA-87 under distinct key hierarchies and FIPS 204 contexts, with no aggregation or pairing. Safety follows the normal `< n/3` quorum argument under signature unforgeability. Liveness requires three correct validators and eventual synchrony. There is no stake, slashing, validator rotation, reward, random beacon or proof of work. Permissionless validator selection and economics are not designed.

Ordinary spenders submit raw transactions through a public RPC edge that does not require validator ML-DSA identity and must not log or attach a persistent caller identifier to the transaction. Validator-authenticated P2P links must not be a requirement for anonymous submission. Network and IP metadata remain outside the cryptographic privacy claim.

### 4.2 Blocks, anchors and cumulative uniqueness

A block has version, `g`, height, parent hash, ordered transactions, transaction root over the canonical full transactions and resulting state root. No timestamp-dependent validity, coinbase, subsidy or governance field. Finality is a quorum of precommit votes. Reorg before finality discards the full provisional block; finalized state never reorgs.

At height `h`, every transaction anchor must be a canonical root at height `max(0, h - 2000) ..= h - 1`. A transaction is valid in that block only if `h <= valid_until`. All proofs use the parent pre-block tree. Uniqueness is normative and cumulative. Initialize `N = parent spent_set` and `K = all historical commitments`. Process transactions in block order. For each transaction require its two input nullifiers to be pairwise distinct and its two output commitments to be pairwise distinct. Then require every nullifier not in `N` and every commitment not in `K`. Only after all checks insert both nullifiers into `N`, both commitments into `K`, and append the two leaves in output order. Any violation makes the whole block invalid. Dummy nullifiers are included in `N` exactly like real ones. Proof verification can be parallel, but the overlay and insertion are serialized and atomic. No transaction spends its own output or another output in the same block. Orphan roots are never retained.

### 4.3 Size, block, state and archive budgets

The fixed two-input/two-output non-proof transaction overhead is:

- version 1 byte, `g` 64 bytes, anchor root 64 bytes, `valid_until` 8 bytes, fee 8 bytes: 145 bytes;
- two nullifiers, 64 bytes each: 128 bytes;
- each output: 64-byte commitment `C`, 1,568-byte ML-KEM-1024 ciphertext, 12-byte nonce, 256-byte padded plaintext and 16-byte GCM tag: 1,916 bytes; two outputs: 3,832 bytes;
- 4-byte canonical proof length.

Total **4,109 bytes plus proof bytes**. With the 1 MiB = 1,048,576-byte proof cap, a maximum transaction is **1,052,685 bytes (approximately 1.004 MiB)**, below the 1.25 MiB cap. The proof journal itself is about 529 bytes plus backend framing; the wire cost of the proof is already counted.

State growth is roughly 128 bytes of nullifiers plus 128 bytes of leaves and up to 256 bytes of tree nodes per transaction, about 0.5 KB. At the 0.8 TPS cap this is about 35 MB/day. The root history is 128 KB. Ordinary nodes keep state and headers and may prune proofs and ciphertexts after finality. Archival nodes that retain full transactions grow by about 4.1 KB plus proof per transaction: roughly **17–69 GiB/day at 0.8 TPS for 250 KiB–1 MiB proofs**. A node that syncs only from a snapshot with no proof archive trusts that snapshot; it is not a full from-genesis verifier.

**Block-budget inconsistency and approved precedence.** Eight transactions at 4,109 bytes overhead plus eight 1 MiB proofs require about 8,421,480 bytes, exceeding the 8,388,608-byte block cap before any block header. The approved rule is that the 8 MiB hard block-byte cap takes precedence and the maximum transaction count remains eight. Therefore eight maximum-size proofs cannot coexist in one block; at maximum proof size only seven transaction bodies fit before overhead. Sixteen outputs per 10-second block is a count and scanning upper bound when eight transactions are byte-feasible, not a guarantee at the 1 MiB proof cap. Phase 1 must resolve the approximately 33 KB overlap from measured proof sizes by lowering the per-proof cap by a few kilobytes or by an explicit future block-cap rebaseline. The cap must not be increased silently.

### 4.4 Scanning budget

At 0.8 transactions/s and two outputs per transaction, the testnet produces at most 16 outputs per 10-second block and **1.6 outputs per wall second**, or 138,240 outputs/day. A wallet with `K` candidate scanning contexts performs one ML-KEM decapsulation, one KDF and one AEAD attempt per output per context. For average cost `c` per attempt, scanning uses `1.6 K c` CPU-seconds per wall second, or `160 K c` percent of one core. If `c = 50 microseconds`, `K = 1` costs 80 microseconds per second, 0.008 percent of one core; `K = 1,000` costs 80 ms per second, 8 percent of one core. If `c = 100 microseconds`, double these. These are planning illustrations only; CPU time depends on hardware and implementation and must be measured in Phase 1/3. Sharing one `h_ek` scanning key across many addresses, with `A` decrypted rather than guessed, avoids a per-address KDF multiplier. A distinct KEM key per address multiplies `K`. The public does not scan for recipients; it sees only ciphertexts and the unproved anonymity question.

### 4.5 Mempool, denial of service and transport

Without a transaction signature there is no accountable user identity and no payer-attributed fee before inclusion. Anyone can submit arbitrary invalid proof bytes. Admission applies cheap bounds, canonical decoding, version/chain ID, fee range, anchor window, expiry and ciphertext length before bounded proof verification. Only fully verified transactions are forwarded. Per-peer and RPC quotas, effect-ID deduplication, nullifier-conflict handling, memory caps and eviction are mandatory. A positive minimum fee plus burned public fee prevents valid zero-value all-dummy no-ops but does not pay for invalid-proof CPU. Bounded queues and rate limits are not economic security. Tier-M requires an anonymous, privacy-preserving anti-DoS design not specified here. This is a High open liveness obligation.

Consensus and mempool integrity do not depend on TLS. Validator messages carry application-layer ML-DSA signatures. Optional transport encryption may use a pure-PQ profile; a classical or hybrid handshake is never a substitute for the proof or consensus signature. No DHT or classical peer identity is in the critical path. A user's network IP and submission timing remain observable unless an outside mix/relay network is added, which is out of scope. No private-fee, encrypted-mempool or anonymous-broadcast property is claimed.

### 4.6 Determinism and canonical serialization

Consensus state is a pure function of canonical bytes and prior state. No wall clock, floating point, random validation, map iteration order or platform-width dependence is allowed. Values are little-endian `u64`; sums are checked integers. Lengths are bounded before allocation. The verifier reconstructs the statement from typed fields. Exactly one canonical encoding is accepted; non-canonical lengths, unknown fields and trailing bytes reject. Receipt metadata is not consensus authority. Client RPC may use JSON but it is never the signed, proof-bound or state-transition encoding.

## 5. Engineering & Testnet Blueprint

### 5.1 Language, dependencies and custom boundary

Rust with a pinned toolchain and lockfile. The guest is Rust compiled to the pinned zkVM RISC-V target. No consensus path uses floating point. The proof backend is the candidate pure-STARK RISC Zero stack under the Phase 1 release manifest. No Groth16, BN254, pairing or elliptic-curve recursion is allowed. Exact accepted version, verifier parameters, control IDs, image ID and per-object hash suite are not declared settled in Stage 0; they are Phase 1 empirical admission gates. Upgrades are hard forks.

Application hashing uses RustCrypto SHA-512, HMAC-SHA-512 and HKDF-SHA-512 pinned and KAT-tested. ML-KEM-1024 follows FIPS 203 with a pinned implementation and FIPS vectors. AES-256-GCM follows NIST SP 800-38D. ML-DSA-87 follows FIPS 204 with the candidate libcrux implementation at a release containing the verified 2026 signature-verification fixes, after advisory and differential audit. ML-DSA appears only in validators and authenticated validator P2P. No user transaction ML-DSA wrappers or public-key fields remain in the spend flow. RNG uses an OS CSPRNG. The codec is Gram's canonical typed codec. Consensus is a fixed-validator Tendermint-style implementation; no unverified claim is made that an off-the-shelf PQ BFT engine exists.

The deliberately custom cryptographic artefacts are the unified note/spend/dummy guest relation, Gram's composition and domain rules, the canonical codec, and the wallet scanning logic. Primitives come from pinned libraries. The guest is custom circuit code and is audited as such.

### 5.2 Workspace and module boundaries

- `gram-types`: canonical field types, chain ID construction, domain tags, limits and versions.
- `gram-crypto`: validator ML-DSA wrappers, KEM/AEAD, SHA/HMAC/HKDF wrappers, key derivation and address-bundle helpers. No user transaction-signing API.
- `gram-codec`: canonical encoding and strict rejection.
- `gram-note`: hidden address, note commitment, nullifier, Merkle path, dummy construction and an independent executable reference.
- `gram-tx`: proof-only statement, effect ID, fixed-arity transaction, no signature path.
- `gram-state`: tree, root history, all-commitment set, spent set, cumulative overlay, burn and supply invariant.
- `gram-zk-guest`: RISC-V guest implementing Section 3.7, including unconditional leaf/path hashing and the bitwise final predicate. It has no node-state or network I/O.
- `gram-zk-host`: pinned prover/verifier, receipt context, image ID, journal comparison, canonical proof handling and size limits.
- `gram-consensus`: fixed-validator BFT, votes, block validity and finality.
- `gram-net`: validator-authenticated envelopes, public anonymous submission edge and bounded framing.
- `gram-mempool`: effect-ID deduplication, quotas and bounded proof-verification queues.
- `gram-node`, `gram-wallet`, `gram-cli`: composition, local proving, scanning contexts, view-key export, diagnostics.
- `spec/vectors`, `spec/reference`, `benches`, `audit`: public vectors, independent reference, benchmarks and evidence.

The independent reference must not share the production relation implementation. It is a test oracle, not a verifier. The guest must not depend on node state. Raw KEM keys are not hashed in the guest; only `h_ek` is in the address relation. No `h_pk`, `pk_sign`, input address or output address appears in a transaction.

### 5.3 Verification and testing strategy

**Proof-only authorization and binding.** A proof without valid knowledge of `sk_spend`, `nk`, opening and address must fail. Mutations of statement, image ID, journal, signature-like wrapper, input/output order, fee, anchor, expiry, nullifier, commitment or ciphertext hash must reject. A proof for another chain or effect cannot be replayed. A modified proof encoding that still verifies for the same journal must have the same `txid` and only one ledger effect. Any proof accepted for changed public fields is a critical failure. Test that no user ML-DSA API exists in the spend path.

**Fixed arity and fees.** Parser accepts exactly two nullifiers and two outputs; counts other than two reject. `fee=0`, all-dummy fee-zero and all-dummy positive-fee transactions reject. `fee > 2^32 - 1` rejects. Outputs that are zero-value valid notes are accepted under conservation.

**Dummy soundness and uniformity.** A positive `v` with a non-member path must fail. No prover-supplied dummy bit exists. `v=0` with an unrelated path is accepted only if all other relation checks hold. All 32 levels must execute for both real and dummy values. Test the guest's RISC-V instruction/cycle count for a real positive input and a zero dummy: they must be identical. If not, do not proceed. Test the bitwise `|` predicate and barriers against LLVM short-circuit/sinking with disassembly or cycle evidence. Test dummy nullifiers for fresh-domain distribution, duplicate rejection, collision attempts and spent-set behavior. A dummy must never let a positive commitment bypass membership, including a mixed-tuple attack where a real note's nullifier is combined with another value.

**Encryption and scanning.** `T_j` must contain only pre-encryption values. A version containing `ct_aead` or `Hct` must fail implementation tests. Wrong key, altered nonce, KEM ciphertext, tag or AAD must fail; malformed length, invalid padding and wrong version fail. On success, recomputed `C` must equal the on-chain `C`, the parsed address must belong to the candidate scanning context and the nullifier must derive correctly. Test one shared scanning key across many addresses, several scanning keys, and no false positive under random tags. Test that scanning RPC does not reveal per-key success timing or logs.

**Anonymity and ZK cannot be unit-tested into existence.** Distribution and timing tests are regression checks only. Require an independent KEM anonymity proof or an accepted anonymous-KEM replacement, a published proof-system ZK simulator argument, and a full QROM composition/unlinkability reduction. Until then the Tier-T labels remain.

**State, overlay and reorg.** Property tests assert `unspent = G - B` with dummy zero contributions, unique nullifiers, unique commitments and atomic rejection. Test both nullifiers in one transaction, across two transactions in one block, against parent state, after restart, after partition and on an invalid proposal. Test anchors at `h - 2000`, older than `h - 2000`, `h < 2000` clamp, inclusive expiry at `h == valid_until` and rejection at `h == valid_until + 1`. Test orphan roots discarded. A block with a violation rejects atomically.

**Codec, fuzzing and randomness.** Canonical codec bijection; rejection of non-minimal length, unknown version, extra fields and trailing bytes. Fuzz decoders, proof receipts, RPC frames, ciphertext scanning, state transition and P2P. Fixed test vectors for chain ID construction from a genesis config, showing `g` precedes and differs from `h_gen`; addresses, empty leaves, commitments and notes derive from that `g`. Public-seed KEM vectors and AEAD tests. Test that a reused dummy nullifier rejects. Verify no production deterministic randomness path.

**Benchmarks.** Pin commit, toolchain, hardware, compiler flags and proof parameters. Report median and p95 local proving, single-core verification, proof size, RAM, block validation with eight proofs, scan decapsulation CPU, real-versus-dummy instruction/cycle counts, and state/archive growth. Rebaseline the approved envelopes from measurements. If proof sizes approach 1 MiB, report the block-byte conflict explicitly instead of raising caps silently.

### 5.4 Revised roadmap and gates

**Phase 1 — Backend admission and relation laboratory.** The revision changes its relation from external signatures to in-proof ownership. Required work: pin and inspect the proof backend release; produce the source/artifact hash manifest; establish the exact hash for every commitment, challenge, control and recursion object; verify no Groth16, EC-DLP or classical ownership path; implement the public-witness guest relation including proof-only authority and dummy rule; measure real versus dummy cycles; establish proof/verify sizes and times. Exit requires an accepted manifest, correct relation behavior, no external user signature, constant-work evidence, and a written list of unresolved soundness, ZK, KEM-anonymity and proof-of-knowledge risks. This document does not itself authorise implementation beyond an approved Phase 1 start.

**Phase 2 — Protocol core and independent reference.** Chain ID construction, canonical types, hidden addresses, notes, nullifiers, tree, fixed arity, proof-only statement and effect IDs, state overlay, supply model and vectors. Exit requires reference agreement, property/fuzz/model tests and deterministic transitions.

**Phase 3 — Wallet trial scanning, private notes and presentation.** Pinned ML-KEM/AES, hidden-address scanning, dummy construction, view-key separation, local proof generation and recipient checking. Exit requires FIPS and differential tests, wrong-key rejection, shared-key and multi-key scans, no secret leakage in plaintext or RPC, and privacy documentation. A proof that a scanning service cannot learn keys is required if remote scanning is proposed.

**Phase 4 — Four-node consensus and network.** BFT, validator envelopes, block production, public submission edge, quotas, sync and cumulative overlay. Exit requires local finality with three correct validators, one-Byzantine safety, invalid block/vote rejection, restart, partition, load, mempool and rate-limit tests.

**Phase 5 — External review and valueless Tier-T testnet.** Publish code, build hashes, parameters, limitations and unresolved obligations. Independent review must address every Critical row in Section 6 or explicitly accept it as Tier-T research risk. The testnet uses test coins only, no redemption, explicit public warnings, snapshots and rollback. It may not claim receiver anonymity, a proven Signature of Knowledge or mainnet-grade security. Tier-M requires a new accepted construction meeting all Section 1.6 gates, not merely removing a warning.

## 6. Cryptographer's Audit Pack & Red-Flag Register

### 6.1 Novelty and glue inventory

1. **Proof-only ownership.** Authorization is `sk_spend -> ak -> A -> C` inside a zkVM proof rather than an external signature. It is intended as a message-bound proof of knowledge, not a conventional signature.
2. **Hidden graph.** Nullifiers bind the full commitment; no public address, `ak`, `pk_sign`, `h_pk`, input owner or output owner appears in a transaction. Proof witness hiding must cover all of them.
3. **Dummy construction.** The relation condition is `v == 0 OR root == anchor`, with no dummy bit, always-computed leaf and 32-level path, fresh dummy secrets and same-domain HMAC nullifiers. Dummy inputs need not be in the tree; dummy outputs are inserted zero-value notes.
4. **Fixed 2x2 arity and positive public fee.** Transaction count/arity is bounded and no-op all-dummy zero-fee transactions are invalid.
5. **Hidden-recipient transmission.** ML-KEM-1024 plus AES-GCM; `T_j` omits `A`, includes `C`, KEM ciphertext and nonce; plaintext contains `A`; recipient trial decapsulates.
6. **Proof statement is the only authorization binding.** The effect ID excludes proof bytes, the full block commits proof-bearing bodies, and statements, ciphertext hashes, commitment openings and nullifiers are bound. Receipt metadata is untrusted.
7. **Validator-only ML-DSA.** Transaction ML-DSA is removed. The only on-chain public keys are validator identities for consensus/P2P, not fund ownership.
8. **Two evidence gaps are structural premises, not code details.** No proof of final-FIPS ML-KEM anonymity and no proof of RISC Zero extraction/non-malleability. They must not be hidden in an implementation claim.

### 6.2 Open obligations

| ID | Severity | Component | Exact question for the cryptographer |
|---|---|---|---|
| **C1** | Critical | Proof soundness and theft | With no external transaction signature, does the pinned backend's precise soundness bound authenticate ownership as well as relation output? A break now permits arbitrary theft and inflation. What is the exact stated-model/QROM bound after considering the hash suite, FRI and recursion? |
| **C2** | Critical | Proof-only authorization | Does the receipt prove knowledge of a coherent `sk_spend`, `nk`, hidden address, opening, path and values for the complete statement? Is extraction sufficient for ledger authorization? Is simulation-extractability or simulation-soundness needed for non-malleability, and is either proved? A generic NIZK PoK does not automatically give a Signature of Knowledge. |
| **C3** | Critical | Receiver anonymity | Does the exact FIPS 203 ML-KEM-1024 transform and implementation have an ANO-CCA/key-privacy proof under chosen-ciphertext and quantum-oracle attacks? If not, what anonymous KEM/PKE replaces it? Off-chain `ek_kem` is not proof. Round-3 Kyber results need an explicit transfer argument. |
| **C4** | Critical | Dummy and guest soundness | Does the compiled guest enforce exactly `v_i == 0 OR root_i == anchor_root` using the same canonical `v_i` in commitment, gate and sum, with no prover flag? Does the unconditional leaf and 32-level path plus bitwise final predicate prevent LLVM from sinking the loop? Are real and dummy cycle counts identical and is anything else leaked? |
| **C5** | Critical | Full unlinkability | Define sender, receiver, amount and graph unlinkability for an adaptive QPT adversary with public leakage. Show ZK, hidden addresses, nullifier PRF, dummy distribution, fixed arity, proof-only authorization and KEM anonymity compose. The KEM premise is currently unproved. |
| **C6** | Critical | Proof ZK | Does the candidate backend have a published simulator argument for random trace padding, hiding commitments, lookup/permutation terminals, recursion masking and public-journal/execution-length hiding? Does any proof field reveal witness or dummy status? |
| **H1** | High | Proof-byte/statement malleability | Does the verifier bind the entire canonical journal, image ID, receipt parameters and hash suite, and ignore untrusted metadata? Can any proof transform alter any public field? Is effect-ID deduplication sufficient? Is the stronger Signature-of-Knowledge property being claimed without proof? |
| **H2** | High | Nullifier and dummy collisions | Can a dummy `nk,C` collide with or grief a real note, or can a view-key holder pre-occupy a future nullifier? Check the 512-bit HMAC collision bound, chosen commitment, spent-set semantics, reuse of dummy nullifiers and whether positive-fee rules really eliminate value-zero no-ops. |
| **H3** | High | KEM anonymity side channels | Does trial decapsulation leak the recipient key by timing, rejection branch, AEAD failure behavior, wallet RPC success or logs? Is the implementation constant-time across wrong keys? Can a global observer with candidate public keys distinguish ciphertext recipient? |
| **H4** | High | HNDL and key compromise | With static KEM keys, later `dk_kem` compromise exposes amounts and recipient linkage for recorded history. Does a `dk+nk` view key preserve spend security while explicitly sacrificing privacy? What is the exact HNDL claim once ML-KEM confidentiality is assumed? |
| **H5** | High | Proof-only transaction binding | Are `g`, anchor, inclusive expiry, fee, both nullifiers, both `C`, both full ciphertexts and both `Hct` bound once and in order? Can a network attacker change fields without a witness or replay across chain/genesis? Does `txid` exclude proof randomness? |
| **H6** | High | Dummy transaction distributions | Are dummy nullifiers and dummy output commitments/ciphertexts indistinguishable from real ones to observers and to proofs? Does using discardable addresses create unspendable notes harmlessly? Does fixed arity really enlarge sets for every flow? |
| **H7** | High | Anonymous submission and DoS | With no user signature, invalid proofs consume CPU without an accountable payer. Can quotas, positive minimum fees and bounded verification prevent mempool exhaustion and block starvation? What privacy-preserving anti-DoS design is required for Tier-M? |
| **H8** | High | Backend release and hash manifest | Which exact receipt version, image and control IDs, verifier context and per-object hash suite are accepted? Are all soundness/ZK fixes present? Is SHA-256 available end-to-end for succinct recursion or are named Poseidon2 objects retained? What is the ≤85-bit BHT cap? |
| **H9** | High | Anonymous view-key boundary | Which exact capabilities do `dk_kem` and `nk` delegation give? Can a view key ever create or forge an authorization proof? Does its exposure link outputs to spends and reveal amounts? Are exported artifacts protected? |
| **M1** | Medium | Fixed-arity budgets | Non-proof overhead is 4,109 bytes; eight 1 MiB proofs plus overhead exceed 8 MiB. Byte cap has approved precedence. Rebaseline from measured sizes. Does every wallet pay scanning CPU for every output, and is it acceptable? |
| **M2** | Medium | Metadata | Public fees, fixed counts, grouping, root history, timing, IP, genesis allocation and collusion remain. Does the privacy claim omit any of these? Is the genesis transparency boundary documented to users? |
| **M3** | Medium | View keys/ciphertext corruption | Define all view-key fields and prove they cannot spend. A sender can send an undeliverable ciphertext or a mismatched opening; the recipient check is not consensus. What is the recovery UX and what is not guaranteed? |
| **M4** | Medium | Codec and scanning parser | Node, guest and wallet must agree on canonical ciphertext lengths, zero padding, address parsing and proof serialization. Can a parser discrepancy misclassify a dummy, accept a non-canonical statement or leak a scan result? |
| **M5** | Medium | Consensus QPT and implementation | Does fixed-validator Tendermint preserve safety and eventual liveness under QPT network scheduling with ML-DSA? Does the concrete consensus, networking and proof-verifier implementation match this specification? |

### 6.3 Known limitations versus mainnet

Revision 3 does not establish an unconditional full shielded pool. FIPS 203 ML-KEM receiver anonymity is unproved. The candidate RISC Zero backend has no published formal ZK simulator or simulation-extractability proof. Tier-T soundness is roughly 85 bits and now covers ownership theft as well as inflation. The hash-profile and release manifest are empirical Phase 1 gates. The design lacks independent audits, constant-time hardening across all dependencies, a privacy-preserving anti-DoS/admission design, metadata protection, private genesis and formal machine-checked proofs. Public fees, fixed arity, transaction grouping, total supply, timing and IP remain observable. A view key exposes privacy. Testnet coins have no value and no redemption. No statement in this document is a mainnet readiness claim.

## 7. Pre-Implementation Decision Gate

The decisions below were answered on 25 December 2026. The approved choices are normative for Revision 3.

1. **Receiver anonymity under FIPS 203 ML-KEM.** Approved option (a): retain ML-KEM-1024 for valueless Tier-T research under an express unproved ciphertext-anonymity assumption, make no receiver-anonymity claim, and require a named anonymous KEM/PKE with a QROM proof and audit (option b) before Tier-M. Trial decapsulation is a scanning mechanism, not evidence of anonymity.
2. **Proof-only authorization and theft tier.** Approved removal of transaction ML-DSA and acceptance that a Tier-T soundness break permits theft and inflation. ML-DSA-87 remains strictly for validators and authenticated validator P2P. Use “message-bound proof of knowledge,” not “established Signature of Knowledge,” until simulation-extractability is proved.
3. **Fixed arity and dummy policy.** Approved exactly two inputs and two outputs, no dummy flag, canonical value-zero bypass, unconditional leaf and 32-level Merkle work, fresh dummy secrets, valid dummy ciphertexts, and `1 <= fee <= 2^32 - 1`.
4. **Scanning and view keys.** Approved local trial decapsulation, `A` omitted from `T_j` and recovered from the plaintext then checked against `C_j`, shared KEM scanning keys, and explicit local view keys without `sk_spend`.
5. **Budget and Phase 1 resumption.** Approved the 8 MiB hard block-byte cap taking precedence over the eight-transaction count cap. Resolve the approximately 33 KB conflict from measured Phase 1 proof sizes. No silent cap increase.

**Residual gates before Phase 2.** The Phase 1 exit must include the backend/hash manifest, dependency audit with no Groth16/EC path, relation and negative tests, actual local benchmarks, and evidence that real and dummy RISC-V cycle counts are identical. The KEM-anonymity, proof extraction/non-malleability, proof ZK and QROM composition are not solved by benchmarks; they remain open proof obligations. Tier-M remains a hard mainnet gate. Until those gates close, the honest label is: **Gram Revision 3 is a conditional experimental post-quantum-resistant shielded-pool blueprint. Its proof-only ownership and receiver-hiding mechanisms are not yet proven at the requested strength, and Tier-T places both theft resistance and conservation behind the approximately 85-bit proof-soundness ceiling.**

## Appendix A — Dated external evidence (non-normative; revalidate)

These findings were reviewed on 25 December 2026. They motivate candidates and gates, not permanent security facts. A new advisory, release or paper does not silently change the frozen design; the accepted manifest or revision process must record it.

- [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final). FIPS 203 defines IND-CCA confidentiality, not the ANO-CCA/key-privacy property required for hidden receivers.
- [RISC Zero v3.2.0 release](https://github.com/risc0/risc0/releases/tag/v3.2.0), the reviewed release branch's receipt source and [security audit log](https://github.com/risc0/rz-security/blob/main/audits/README.md). The release fixes multiple issues and is a candidate, not an accepted frozen proof backend. The source exposes hash-suite and control-ID machinery; end-to-end performance and the exact SHA-256/Poseidon2 boundary remain Phase 1 evidence.
- [RUSTSEC-2026-0076](https://rustsec.org/advisories/RUSTSEC-2026-0076.html) and [RUSTSEC-2026-0077](https://rustsec.org/advisories/RUSTSEC-2026-0077.html): libcrux-ml-dsa hint-decoding panic and signer-response norm verification error, patched in versions >= 0.0.8. The [2026 libcrux boundary audit](https://eprint.iacr.org/2026/192) reports further implementation-boundary issues. These affect validator ML-DSA candidate selection, not the proof-only user authorization.
- [SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model), [SP1 audits](https://github.com/succinctlabs/sp1/tree/main/audits), [Plonky3 LogUp leakage issue](https://github.com/Plonky3/Plonky3/issues/2590), [Stwo documentation](https://docs.starknet.io/learn/S-two-book/why-stwo), [ZK-WHIR preprint](https://eprint.iacr.org/2026/391), and [OpenVM audit](https://reports.zksecurity.xyz/reports/openvm/).
- [Grubbs, Maram and Paterson, “Anonymous, Robust Post-Quantum Public Key Encryption”](https://eprint.iacr.org/2021/708) and [Maram and Xagawa, ANO-CCA security for Kyber](https://eprint.iacr.org/2022/1696). Round-3 Kyber anonymity results do not automatically cover the final FIPS 203 transform. A review found no published final-FIPS anonymity proof; that is an absence-of-evidence finding, not a proof of impossibility.
- [BHT quantum collision search](https://arxiv.org/abs/quant-ph/9705002) and [BLAKE3 chaining-value limitation](https://github.com/BLAKE3-team/BLAKE3/issues/441#issuecomment-2579214289).
- [Tendermint consensus safety/liveness reference](https://arxiv.org/abs/1807.04938).
