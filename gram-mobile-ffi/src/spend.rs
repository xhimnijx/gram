//! Send planning, offline signing, raw-transaction codec and payment proofs.

use std::collections::HashMap;

use gram_circuit_v1::native::{compute_merkle_root_v1, hash_leaf_v1};
use gram_circuit_v1::types::Val;
use gram_circuit_v1::{ProofV1, StatementV1, MAX_PROOF_V1_BYTES, STATEMENT_V1_BYTES};
use gram_crypto::os_random;
use gram_pow::{
    classify_tx_kind_v1, decode_exit_openings_v1, encode_exit_openings_v1, hash_pool_v1,
    DigestV1, TxKindV1, CT_V1_LEN, EXIT_OPENINGS_V1_LEN,
};
use gram_storage::{BlockTransaction, TxKind};
use gram_wallet::address::{decode_address_v1, encode_address_v1, AddressV1};
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, UnsignedSpendBundleV1,
};
use gram_wallet::memo::verify_outgoing_record_against_tx_v1;
use gram_wallet::payment::{verify_payment_proof_v1, PaymentProofV1};
use gram_wallet::pow::{PowWallet, RealSpendProverV1};
use gram_wallet::{
    canonical_words_v1, digest_to_field_v1, field_to_digest_v1, ScanTelemetry,
};
use serde_json::{json, Value};
use zeroize::Zeroize;

use crate::sync::{parse_anchor_roots, parse_commitment_paths};
use crate::util::{map_wallet_error, parse_network};
use crate::wallet_state::WalletState;
use crate::{
    BuiltTransaction, MobileWalletError, SendPlan, VerifiedPaymentProof,
};

/// `statement || ct0 || ct1 || exit_flag || proof_len` without optional fields.
const TX_RECORD_FIXED_BYTES: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN + 1 + 4;
const MAX_RAW_TX_BYTES: usize = TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + MAX_PROOF_V1_BYTES;
const MAX_RAW_TX_FRAME_BYTES: usize = MAX_RAW_TX_BYTES + 4;
const PAYMENT_PROOF_FORMAT: &str = "gram-mobile-payment-proof/1";
const MAX_CALLER_PAYMENT_PROOF_JSON_BYTES: usize = 4 * 1024 * 1024;

fn invalid_input(message: impl Into<String>) -> MobileWalletError {
    MobileWalletError::InvalidInput {
        message: message.into(),
    }
}

fn invalid_proof(message: impl Into<String>) -> MobileWalletError {
    MobileWalletError::InvalidProof {
        message: message.into(),
    }
}

/// One planned input note. Zeroized on drop because it will become a spend
/// witness; only public fields (commitment value/index) are exposed.
pub(crate) struct PlanInput {
    pub(crate) commitment: DigestV1,
    pub(crate) leaf_index: u64,
    pub(crate) value: u64,
}

/// Single-use send plan. Dropping it zeroizes one-time openings and clears the
/// input list. The recipient address/memo are public chain data.
pub(crate) struct SendPlanData {
    pub(crate) recipient: AddressV1,
    pub(crate) amount: u64,
    pub(crate) fee: u64,
    pub(crate) memo: String,
    pub(crate) change_atoms: u64,
    pub(crate) anchor_height: u64,
    pub(crate) anchor_root: DigestV1,
    pub(crate) recipient_rho: [u32; 4],
    pub(crate) recipient_rcm: [u32; 4],
    pub(crate) change_rho: [u32; 4],
    pub(crate) change_rcm: [u32; 4],
    pub(crate) inputs: Vec<PlanInput>,
}

impl Drop for SendPlanData {
    fn drop(&mut self) {
        self.recipient_rho.zeroize();
        self.recipient_rcm.zeroize();
        self.change_rho.zeroize();
        self.change_rcm.zeroize();
        self.inputs.clear();
    }
}

fn fresh_words4() -> Result<[u32; 4], MobileWalletError> {
    let bytes = os_random::<16>().map_err(|_| MobileWalletError::Internal {
        message: "operating system CSPRNG unavailable".into(),
    })?;
    Ok(canonical_words_v1(&bytes))
}

fn fresh_plan_id(existing: &HashMap<String, SendPlanData>) -> Result<String, MobileWalletError> {
    for _ in 0..8 {
        let bytes = os_random::<16>().map_err(|_| MobileWalletError::Internal {
            message: "operating system CSPRNG unavailable".into(),
        })?;
        let candidate = hex::encode(bytes);
        if !existing.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    Err(MobileWalletError::Internal {
        message: "cannot allocate a unique plan id".into(),
    })
}

/// Select one note or a pair with strictly positive change (`want = amount +
/// fee + 1`), mirroring the CLI's deterministic positive-change algorithm.
fn select_spendable(
    wallet: &PowWallet,
    needed: u64,
) -> Result<(Vec<(DigestV1, u64)>, u64), MobileWalletError> {
    if needed == 0 {
        return Err(invalid_input("amount+fee must be positive"));
    }
    let want = needed
        .checked_add(1)
        .ok_or_else(|| invalid_input("amount+fee overflow"))?;
    let mut candidates: Vec<(DigestV1, u64)> = wallet
        .spendable_notes()
        .into_iter()
        .filter_map(|commitment| {
            wallet
                .note(&commitment)
                .map(|note| (commitment, note.value))
        })
        .collect();
    candidates.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    if let Some((commitment, value)) = candidates.iter().find(|(_, value)| *value >= want) {
        return Ok((vec![(*commitment, *value)], value - needed));
    }
    let mut best: Option<(usize, usize, u64)> = None;
    for left in 0..candidates.len() {
        for right in (left + 1)..candidates.len() {
            let Some(sum) = candidates[left].1.checked_add(candidates[right].1) else {
                continue;
            };
            if sum >= want {
                let replace = match best {
                    None => true,
                    Some((_, _, best_sum)) => sum < best_sum,
                };
                if replace {
                    best = Some((left, right, sum));
                }
            }
        }
        if candidates[left].1 >= want {
            break;
        }
    }
    let Some((left, right, sum)) = best else {
        return Err(invalid_input(
            "no spendable single note or pair covers amount+fee with positive change",
        ));
    };
    Ok((
        vec![candidates[left], candidates[right]],
        sum - needed,
    ))
}

/// Parse anchor roots, require the wallet to be synced to the node tip, and
/// require the node tip root to equal the wallet's commitment root at that
/// height.
fn validate_anchor(
    wallet: &PowWallet,
    anchor_roots_rpc_result_json: &str,
) -> Result<(u64, DigestV1), MobileWalletError> {
    let anchor = parse_anchor_roots(anchor_roots_rpc_result_json)?;
    if wallet.tip_height() != Some(anchor.tip_height) {
        return Err(invalid_input(
            "wallet is not synced to the anchor tip height",
        ));
    }
    match wallet.commitment_root_at(anchor.tip_height) {
        Some(root) if root == anchor.root => Ok((anchor.tip_height, anchor.root)),
        Some(_) => Err(MobileWalletError::ReorgDetected {
            rollback_height: anchor.tip_height,
        }),
        None => Err(invalid_input("wallet has no commitment root at the anchor tip")),
    }
}

pub(crate) fn plan_send(
    state: &mut WalletState,
    recipient_address: String,
    amount_atoms: u64,
    fee_atoms: u64,
    memo: String,
    anchor_roots_rpc_result_json: &str,
) -> Result<SendPlan, MobileWalletError> {
    if amount_atoms == 0 {
        return Err(invalid_input("amount_atoms must be at least 1"));
    }
    if fee_atoms == 0 || fee_atoms > u64::from(u32::MAX) {
        return Err(invalid_input("fee_atoms must be in 1..=4294967295"));
    }
    if memo.len() > 88 {
        return Err(invalid_input("memo exceeds 88 UTF-8 bytes"));
    }
    let recipient = decode_address_v1(&recipient_address)
        .map_err(|_| MobileWalletError::InvalidAddress {
            message: "recipient address is invalid".into(),
        })?;
    if recipient.network != state.network {
        return Err(MobileWalletError::NetworkMismatch {
            message: "recipient address network does not match the wallet network".into(),
        });
    }
    if state.wallet.subaddress_key(0).is_none() {
        return Err(MobileWalletError::Internal {
            message: "primary change subaddress is unavailable".into(),
        });
    }
    let (anchor_height, anchor_root) = validate_anchor(&state.wallet, anchor_roots_rpc_result_json)?;
    let needed = amount_atoms
        .checked_add(fee_atoms)
        .ok_or_else(|| invalid_input("amount+fee overflow"))?;
    let (selected, change_atoms) = select_spendable(&state.wallet, needed)?;
    let mut inputs = Vec::with_capacity(selected.len());
    for (commitment, value) in selected {
        let witness = state
            .wallet
            .spendable_witness(&commitment)
            .map_err(|_| invalid_input("selected note is no longer spendable"))?;
        let leaf_index = witness.leaf_index.ok_or_else(|| MobileWalletError::Internal {
            message: "selected note has no leaf index".into(),
        })?;
        if witness.value != value {
            return Err(MobileWalletError::Internal {
                message: "selected note value changed during planning".into(),
            });
        }
        inputs.push(PlanInput {
            commitment,
            leaf_index,
            value,
        });
    }
    if inputs.is_empty() || inputs.len() > 2 {
        return Err(MobileWalletError::Internal {
            message: "send planning produced an unsupported input count".into(),
        });
    }
    let plan_id = fresh_plan_id(&state.plans)?;
    let recipient_rho = fresh_words4()?;
    let recipient_rcm = fresh_words4()?;
    let change_rho = fresh_words4()?;
    let change_rcm = fresh_words4()?;
    let canonical_recipient = encode_address_v1(&recipient).map_err(map_wallet_error)?;
    let plan = SendPlanData {
        recipient,
        amount: amount_atoms,
        fee: fee_atoms,
        memo,
        change_atoms,
        anchor_height,
        anchor_root,
        recipient_rho,
        recipient_rcm,
        change_rho,
        change_rcm,
        inputs,
    };
    let commitment_indices: Vec<u64> = plan.inputs.iter().map(|input| input.leaf_index).collect();
    state.plans.insert(plan_id.clone(), plan);
    Ok(SendPlan {
        plan_id,
        recipient_address: canonical_recipient,
        amount_atoms,
        fee_atoms,
        change_atoms,
        anchor_height,
        commitment_indices,
    })
}

fn note_leaf_bits(index: u64) -> [bool; 32] {
    std::array::from_fn(|level| ((index >> level) & 1) == 1)
}

pub(crate) fn build_signed_tx(
    state: &mut WalletState,
    plan_id: &str,
    commitment_paths_rpc_results_json: &[String],
) -> Result<BuiltTransaction, MobileWalletError> {
    // A plan is single-use: consume it before validation so a failed or
    // interrupted attempt can never be replayed (and one-time openings drop
    // with the plan value on every exit path).
    let plan = state
        .plans
        .remove(plan_id)
        .ok_or_else(|| invalid_input("unknown or already used plan_id"))?;
    let g_pool1 = state.wallet.g_pool1();
    if state.wallet.tip_height() != Some(plan.anchor_height) {
        return Err(invalid_input(
            "wallet tip changed since the send plan was created; create a new plan",
        ));
    }
    if state.wallet.commitment_root() != plan.anchor_root
        || state.wallet.commitment_root_at(plan.anchor_height) != Some(plan.anchor_root)
    {
        return Err(MobileWalletError::ReorgDetected {
            rollback_height: plan.anchor_height,
        });
    }
    if plan.inputs.is_empty() || plan.inputs.len() > 2 {
        return Err(MobileWalletError::Internal {
            message: "send plan input count is unsupported".into(),
        });
    }
    if state.wallet.subaddress_key(0).is_none() {
        return Err(MobileWalletError::Internal {
            message: "primary change subaddress is unavailable".into(),
        });
    }
    let paths = parse_commitment_paths(commitment_paths_rpc_results_json)?;
    if paths.len() != plan.inputs.len() {
        return Err(invalid_input(
            "commitment path count does not match the send plan",
        ));
    }
    let g_field = digest_to_field_v1(&g_pool1).map_err(map_wallet_error)?;
    let zero_field = digest_to_field_v1(&DigestV1::default()).map_err(map_wallet_error)?;
    let mut bundle_inputs: Vec<BundleInputV1> = Vec::with_capacity(plan.inputs.len());
    for input in &plan.inputs {
        let fetched = paths
            .get(&input.leaf_index)
            .ok_or_else(|| invalid_input("missing commitment path for a planned input"))?;
        let note = state
            .wallet
            .note(&input.commitment)
            .ok_or_else(|| invalid_input("planned note is no longer in the wallet"))?;
        if note.value != input.value {
            return Err(invalid_input("planned note value changed"));
        }
        let witness = state
            .wallet
            .spendable_witness(&input.commitment)
            .map_err(|_| invalid_input("planned note is no longer spendable"))?;
        if witness.leaf_index != Some(input.leaf_index)
            || witness.value != input.value
            || witness.root != plan.anchor_root
        {
            return Err(invalid_input(
                "wallet witness does not match the send plan leaf index or anchor",
            ));
        }
        let bits = note_leaf_bits(input.leaf_index);
        if fetched.index != input.leaf_index
            || fetched.root != plan.anchor_root
            || fetched.path != witness.path
            || fetched.position_bits != bits
        {
            return Err(invalid_input(
                "commitment path does not match the wallet witness or plan anchor",
            ));
        }
        // NodeV1's getcommitmentpath currently returns the stored raw
        // commitment in `leaf`; some compatible RPC descriptions describe the
        // same value as the hashed Merkle leaf. Bind the field to this note in
        // either canonical representation, then prove the exact Merkle root
        // from the wallet's own path below.
        let hashed_leaf = field_to_digest_v1(&hash_leaf_v1(
            &g_field,
            &digest_to_field_v1(&input.commitment).map_err(map_wallet_error)?,
        ));
        if fetched.leaf != input.commitment && fetched.leaf != hashed_leaf {
            return Err(invalid_input(
                "commitment path leaf does not match the planned note",
            ));
        }
        let mut siblings_fields: [[Val; 12]; 32] = [zero_field; 32];
        for level in 0..32usize {
            siblings_fields[level] =
                digest_to_field_v1(&fetched.path[level]).map_err(map_wallet_error)?;
        }
        let cm_field = digest_to_field_v1(&input.commitment).map_err(map_wallet_error)?;
        let root_from_rpc = compute_merkle_root_v1(&g_field, &cm_field, &fetched.position_bits, &siblings_fields);
        if field_to_digest_v1(&root_from_rpc) != plan.anchor_root {
            return Err(invalid_input(
                "commitment path does not reproduce the plan anchor root",
            ));
        }
        bundle_inputs.push(BundleInputV1 {
            is_dummy: false,
            subaddr: note.subaddr_idx,
            value: note.value,
            rho: note.rho,
            rcm: note.rcm,
            pos_bits: fetched.position_bits,
            siblings: fetched.path,
        });
    }

    let bundle = UnsignedSpendBundleV1 {
        g_pool1,
        anchor_root: plan.anchor_root,
        height: plan.anchor_height,
        fee: plan.fee,
        inputs: bundle_inputs,
        recipient: BundleRecipientV1 {
            pk: plan.recipient.pk,
            ek_kem: plan.recipient.ek,
            value: plan.amount,
            rho: plan.recipient_rho,
            rcm: plan.recipient_rcm,
            memo: plan.memo.clone(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: 0,
            value: plan.change_atoms,
            rho: plan.change_rho,
            rcm: plan.change_rcm,
        },
        exit_openings: None,
    };

    // Derive the cold signer only for this signing call and drop it promptly.
    let signer = ColdSignerV1::from_mnemonic_25_v1(
        state.mnemonic.as_str(),
        state.passphrase.as_str(),
        state.chain_id,
        state.account,
    )
    .map_err(map_wallet_error)?;
    let signed = signer
        .sign(&bundle, &RealSpendProverV1)
        .map_err(map_wallet_error)?;
    drop(signer);
    let transaction = signed.transaction;
    let txid = transaction.txid().map_err(map_wallet_error)?;

    // Authenticate the memo02 outgoing record from ct1 using the public
    // scanner (which decapsulates with the primary KEM key, verifies the view
    // tag, AEAD-decrypts and checks the OVK MAC/commitment), then bind the
    // record to the signed transaction before constructing the payment proof.
    let change_keys = state
        .wallet
        .subaddress_key(0)
        .ok_or_else(|| MobileWalletError::Internal {
            message: "primary change subaddress is unavailable".into(),
        })?;
    let change_commitment = field_to_digest_v1(&transaction.statement.cm_out[1]);
    let mut telemetry = ScanTelemetry::default();
    let scanned = change_keys
        .scan_output_v1(&change_commitment, &transaction.ct1, &mut telemetry)
        .map_err(|_| MobileWalletError::Internal {
            message: "cannot decrypt the signed change output with the primary key".into(),
        })?;
    let record = scanned.outgoing.as_ref().ok_or_else(|| MobileWalletError::Internal {
        message: "signed change output has no memo02 outgoing record".into(),
    })?;
    verify_outgoing_record_against_tx_v1(
        &g_pool1,
        &change_keys.ovk,
        &scanned.self_rho,
        &scanned.self_rcm,
        record,
        1,
        &transaction,
    )
    .map_err(|_| MobileWalletError::Internal {
        message: "outgoing memo02 record failed transaction authentication".into(),
    })?;
    if record.pk != plan.recipient.pk
        || record.value != plan.amount
        || record.rho != plan.recipient_rho
        || record.rcm != plan.recipient_rcm
        || record.memo != plan.memo.as_bytes()
    {
        return Err(MobileWalletError::Internal {
            message: "outgoing record does not match the send plan".into(),
        });
    }
    let proof = PaymentProofV1::new(
        &g_pool1,
        &txid,
        0,
        &record.pk,
        record.value,
        record.rho,
        record.rcm,
        record.sent_shared_secret,
    )
    .map_err(|_| MobileWalletError::Internal {
        message: "cannot construct payment proof".into(),
    })?;
    let verified = verify_payment_proof_v1(
        &proof,
        &transaction,
        &g_pool1,
        &plan.recipient.pk,
        plan.amount,
    )
    .map_err(|_| MobileWalletError::Internal {
        message: "generated payment proof did not verify against the signed transaction".into(),
    })?;
    if verified.value != plan.amount || verified.memo != plan.memo.as_bytes() {
        return Err(MobileWalletError::Internal {
            message: "generated payment proof value or memo mismatch".into(),
        });
    }
    let raw = encode_raw_transaction(&transaction)?;
    let recipient_address = encode_address_v1(&plan.recipient).map_err(map_wallet_error)?;
    let proof_hex = proof.to_hex().map_err(|_| MobileWalletError::Internal {
        message: "cannot encode payment proof".into(),
    })?;
    let envelope = json!({
        "format": PAYMENT_PROOF_FORMAT,
        "proof_hex": proof_hex,
        "raw_tx_hex": hex::encode(&raw),
        "recipient_address": recipient_address,
        "txid_hex": hex::encode(txid),
    });
    let payment_proof_json = serde_json::to_string(&envelope).map_err(|_| {
        MobileWalletError::Internal {
            message: "cannot serialize payment proof envelope".into(),
        }
    })?;
    Ok(BuiltTransaction {
        raw_tx_hex: hex::encode(&raw),
        txid_hex: hex::encode(txid),
        fee_atoms: plan.fee,
        change_atoms: plan.change_atoms,
        payment_proof_json,
    })
}

/// Extract the plaintext recipient memo from a signed transaction's memo02
/// change record using the primary key. Used for history rows that are still
/// pending (before a payment record exists in the core wallet).
pub(crate) fn outgoing_memo_from_tx(
    wallet: &PowWallet,
    transaction: &BlockTransaction,
) -> Option<Vec<u8>> {
    let keys = wallet.subaddress_key(0)?;
    let expected = field_to_digest_v1(&transaction.statement.cm_out[1]);
    let mut telemetry = ScanTelemetry::default();
    let scanned = keys.scan_output_v1(&expected, &transaction.ct1, &mut telemetry).ok()?;
    scanned.outgoing.map(|record| record.memo)
}

/// Canonical raw transaction codec, equivalent to `gram-rpc::wire`:
/// `statement(345) || ct0(1852) || ct1(1852) || exit_flag(1)`
/// `|| [exit_openings(176) if TurnstileExit] || proof_len(u32 LE) || proof`.
pub(crate) fn encode_raw_transaction(
    transaction: &BlockTransaction,
) -> Result<Vec<u8>, MobileWalletError> {
    if transaction.proof.len() > MAX_PROOF_V1_BYTES {
        return Err(invalid_input("transaction proof exceeds MAX_PROOF_V1_BYTES"));
    }
    let statement = transaction
        .statement
        .to_bytes()
        .map_err(|_| invalid_input("transaction statement is invalid"))?;
    let mut out = Vec::with_capacity(
        TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + transaction.proof.len(),
    );
    out.extend_from_slice(&statement);
    out.extend_from_slice(&transaction.ct0);
    out.extend_from_slice(&transaction.ct1);
    match (transaction.kind().ok(), &transaction.exit_openings) {
        (Some(TxKind::Normal), None) => out.push(0),
        (Some(TxKind::TurnstileExit), Some(openings)) => {
            out.push(1);
            let encoded = encode_exit_openings_v1(openings)
                .map_err(|_| invalid_input("transaction exit openings are invalid"))?;
            out.extend_from_slice(&encoded);
        }
        _ => {
            return Err(invalid_input(
                "transaction kind and exit openings are inconsistent",
            ))
        }
    }
    out.extend_from_slice(&(transaction.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&transaction.proof);
    Ok(out)
}

fn decode_raw_transaction_record(record: &[u8]) -> Result<BlockTransaction, MobileWalletError> {
    if record.len() > MAX_RAW_TX_BYTES {
        return Err(invalid_proof("transaction record exceeds the maximum size"));
    }
    if record.len() < TX_RECORD_FIXED_BYTES {
        return Err(invalid_proof("truncated transaction record"));
    }
    let statement = StatementV1::from_bytes(&record[..STATEMENT_V1_BYTES])
        .map_err(|_| invalid_proof("invalid transaction statement"))?;
    let mut ct0 = [0u8; CT_V1_LEN];
    ct0.copy_from_slice(&record[STATEMENT_V1_BYTES..STATEMENT_V1_BYTES + CT_V1_LEN]);
    let mut ct1 = [0u8; CT_V1_LEN];
    ct1.copy_from_slice(
        &record[STATEMENT_V1_BYTES + CT_V1_LEN..STATEMENT_V1_BYTES + 2 * CT_V1_LEN],
    );
    let kind = classify_tx_kind_v1(&ct0, &ct1);
    let mut at = STATEMENT_V1_BYTES + 2 * CT_V1_LEN;
    let exit_flag = record[at];
    at += 1;
    let exit_openings = match (kind, exit_flag) {
        (TxKindV1::Normal, 0) => None,
        (TxKindV1::TurnstileExit, 1) => {
            if record.len() < at + EXIT_OPENINGS_V1_LEN + 4 {
                return Err(invalid_proof("truncated TurnstileExit openings"));
            }
            let openings = decode_exit_openings_v1(&record[at..at + EXIT_OPENINGS_V1_LEN])
                .map_err(|_| invalid_proof("invalid TurnstileExit openings"))?;
            at += EXIT_OPENINGS_V1_LEN;
            Some(openings)
        }
        (TxKindV1::Invalid, _) => return Err(invalid_proof("invalid pool_v1 ciphertext layout")),
        _ => {
            return Err(invalid_proof(
                "exit opening flag does not match ciphertext kind",
            ))
        }
    };
    if record.len() < at + 4 {
        return Err(invalid_proof("truncated proof length"));
    }
    let proof_len = u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    if proof_len > MAX_PROOF_V1_BYTES {
        return Err(invalid_proof("proof length exceeds MAX_PROOF_V1_BYTES"));
    }
    let end = at
        .checked_add(proof_len)
        .ok_or_else(|| invalid_proof("proof length overflow"))?;
    if record.len() != end {
        return Err(invalid_proof(
            "proof length does not match the record length",
        ));
    }
    let proof = record[at..end].to_vec();
    ProofV1::decode(&proof).map_err(|_| invalid_proof("invalid ProofV1 encoding"))?;
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

fn decode_raw_transaction(raw: &[u8]) -> Result<BlockTransaction, MobileWalletError> {
    if raw.len() > MAX_RAW_TX_FRAME_BYTES {
        return Err(invalid_proof("transaction frame exceeds the maximum size"));
    }
    if raw.len() >= 4 {
        let framed_len = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        if framed_len == raw.len() - 4 {
            return decode_raw_transaction_record(&raw[4..]);
        }
    }
    decode_raw_transaction_record(raw)
}

/// Verify a self-contained `gram-mobile-payment-proof/1` envelope completely
/// offline. The expected chain context is the deterministic product network
/// mapping for `expected_network`; a proof from another chain is rejected.
pub(crate) fn wallet_verify_payment_proof(
    proof_json: &str,
    expected_network: &str,
) -> Result<VerifiedPaymentProof, MobileWalletError> {
    let expected_network_id = parse_network(expected_network)?;
    let expected_chain = crate::chain_id_for_network(expected_network)?;
    let expected_g_pool1 = hash_pool_v1(&expected_chain);
    if proof_json.len() > MAX_CALLER_PAYMENT_PROOF_JSON_BYTES {
        return Err(invalid_proof("payment proof envelope is too large"));
    }
    let value: Value = serde_json::from_str(proof_json)
        .map_err(|_| invalid_proof("payment proof envelope is not valid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_proof("payment proof envelope must be a JSON object"))?;
    let format = object
        .get("format")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_proof("payment proof envelope is missing format"))?;
    if format != PAYMENT_PROOF_FORMAT {
        return Err(invalid_proof("unsupported payment proof envelope format"));
    }
    let proof_hex = object
        .get("proof_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_proof("payment proof envelope is missing proof_hex"))?;
    let raw_tx_hex = object
        .get("raw_tx_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_proof("payment proof envelope is missing raw_tx_hex"))?;
    let recipient_address_input = object
        .get("recipient_address")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_proof("payment proof envelope is missing recipient_address"))?;
    let txid_hex = object
        .get("txid_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_proof("payment proof envelope is missing txid_hex"))?;
    let recipient = decode_address_v1(recipient_address_input)
        .map_err(|_| invalid_proof("payment proof recipient address is invalid"))?;
    if recipient.network != expected_network_id {
        return Err(MobileWalletError::NetworkMismatch {
            message: "payment proof recipient network does not match expected_network".into(),
        });
    }
    let proof = PaymentProofV1::from_hex(proof_hex)
        .map_err(|_| invalid_proof("payment proof is not a canonical PaymentProofV1"))?;
    let raw_tx = hex::decode(raw_tx_hex)
        .map_err(|_| invalid_proof("payment proof raw_tx_hex is not hexadecimal"))?;
    let transaction = decode_raw_transaction(&raw_tx)?;
    let txid = transaction
        .txid()
        .map_err(|_| invalid_proof("payment proof transaction has no valid txid"))?;
    let envelope_txid = crate::util::decode_hash_hex(txid_hex)
        .map_err(|_| invalid_proof("payment proof txid_hex is invalid"))?;
    if envelope_txid != txid || proof.txid != txid {
        return Err(invalid_proof("payment proof txid does not match the transaction"));
    }
    let verified = verify_payment_proof_v1(
        &proof,
        &transaction,
        &expected_g_pool1,
        &recipient.pk,
        1,
    )
    .map_err(|_| invalid_proof("payment proof cryptographic verification failed"))?;
    let recipient_address = encode_address_v1(&recipient).map_err(|_| {
        invalid_proof("payment proof recipient address cannot be canonically encoded")
    })?;
    Ok(VerifiedPaymentProof {
        valid: true,
        txid_hex: hex::encode(txid),
        value_atoms: verified.value,
        amount_atoms: verified.value,
        memo: crate::sanitize::display_memo_bytes(&verified.memo),
        recipient_address,
    })
}
