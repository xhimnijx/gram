//! Phase V1-4 watch-only wallet and offline cold signer for canonical
//! `UnsignedSpendBundleV1` (magic `GRAMUSB1`, checksummed, bounded).

use gram_circuit_v1::native::{
    compute_merkle_root_v1, hash_addr_v1, hash_nf_v1, relation_v1, WitnessV1,
};
use gram_circuit_v1::types::{StatementV1, Val, FEE_MAX};
use gram_crypto::sha512;
use gram_crypto::ml_kem;
use gram_crypto::ml_kem::MlKemKeyPair;
use gram_crypto::os_random;
use gram_pow::{
    decode_digest_v1, decode_exit_openings_v1, encode_digest_v1, note_commitment_v1,
    turnstile_exit_ciphertext_v1, validate_normal_ciphertext_v1, validate_turnstile_exit_v1,
    DigestV1, ExitOpeningV1, CT_V1_LEN,
};
use gram_storage::{BlockBody, BlockTransaction, Storage, TxKind};
use gram_types::Hash;
use zeroize::{Zeroize, Zeroizing};

use crate::coinselect::{CoinCandidateV1, FeeTier};
use crate::memo::{
    make_outgoing_record_v1, verify_outgoing_record_against_tx_v1, MemoV1,
    OutgoingPaymentRecord,
};
use crate::pow::NoteOrigin;
use crate::{ScanTelemetry, WalletKeys};
use crate::mnemonic::{
    derive_subaddress_v1, master_key_v1, ovk_from_master_v1, parse_mnemonic_25_v1,
    FullViewKeyV1, ARGON2_PRODUCTION_V1, MAX_GAP_V1,
};
use crate::pow::{
    RealSpendProverV1, TxOutputSpecV1, TxProveRequestV1, TxProver, TxWitnessInputV1,
};
use crate::{
    digest_to_field_v1, encrypt_note_v1_with_memo_with_seed_and_secret,
    encrypt_outgoing_record_output_v1, field_to_digest_v1, fresh_dummy_input_v1,
    value_limbs_v1, words_to_field_v1, WalletError,
};

pub const UNSIGNED_BUNDLE_MAGIC_V1: &[u8; 8] = b"GRAMUSB1";
pub const UNSIGNED_BUNDLE_VERSION_V1: u8 = 1;
pub const UNSIGNED_BUNDLE_CHECKSUM_DOMAIN_V1: &[u8] = b"gram/v1/unsigned-spend-checksum";
pub const UNSIGNED_BUNDLE_CHECKSUM_LEN_V1: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInputV1 {
    pub is_dummy: bool,
    pub subaddr: u32,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub pos_bits: [bool; 32],
    pub siblings: [DigestV1; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleRecipientV1 {
    pub pk: DigestV1,
    pub ek_kem: [u8; gram_crypto::ML_KEM_1024_PUBLIC_KEY_LEN],
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub memo: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleChangeV1 {
    pub is_self: bool,
    pub subaddr: u32,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedSpendBundleV1 {
    pub g_pool1: DigestV1,
    pub anchor_root: DigestV1,
    pub height: u64,
    pub fee: u64,
    pub inputs: Vec<BundleInputV1>,
    pub recipient: BundleRecipientV1,
    pub change: BundleChangeV1,
    pub exit_openings: Option<[ExitOpeningV1; 2]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdSignSummary {
    pub g_pool1: DigestV1,
    pub anchor_root: DigestV1,
    pub height: u64,
    pub fee: u64,
    pub input_count: u8,
    pub input_subaddrs: Vec<u32>,
    pub recipient_pk: DigestV1,
    pub recipient_ek_fingerprint: [u8; 32],
    pub recipient_memo: String,
    pub recipient_value: u64,
    pub change_subaddr: u32,
    pub change_pk: DigestV1,
    pub change_value: u64,
    pub change_is_self: bool,
    pub is_exit: bool,
    pub kind: TxKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransactionBundleV1 {
    pub transaction: BlockTransaction,
    pub summary: ColdSignSummary,
}

impl SignedTransactionBundleV1 {
    pub fn txid(&self) -> Result<Hash, WalletError> {
        self.transaction
            .txid()
            .map_err(|_| WalletError::InvalidColdBundle)
    }
}

#[derive(Clone)]
pub struct WatchOnlyWallet {
    pub view: FullViewKeyV1,
    pub notes: Vec<WatchNoteV1>,
    pub payments: Vec<WatchPaymentV1>,
    pub tip_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchNoteV1 {
    pub idx: u32,
    pub pk: DigestV1,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub commitment: DigestV1,
    pub created_height: u64,
    pub output_index: u8,
    pub origin: NoteOrigin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchPaymentV1 {
    pub txid: Hash,
    pub height: u64,
    pub recipient_output_index: u8,
    pub record: OutgoingPaymentRecord,
    pub ct0: [u8; gram_pow::CT_V1_LEN],
    pub ct1: [u8; gram_pow::CT_V1_LEN],
}

impl std::fmt::Debug for WatchOnlyWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchOnlyWallet")
            .field("g_pool1", &self.view.g_pool1)
            .field("gap", &self.view.gap)
            .field("notes", &self.notes.len())
            .field("payments", &self.payments.len())
            .field("tip_height", &self.tip_height)
            .finish()
    }
}

impl Drop for WatchOnlyWallet {
    fn drop(&mut self) {
        for note in &mut self.notes {
            note.rho.zeroize();
            note.rcm.zeroize();
        }
        for payment in &mut self.payments {
            payment.record.sent_shared_secret.zeroize();
        }
    }
}

impl WatchOnlyWallet {
    pub fn from_full_view_key(view: FullViewKeyV1) -> Self {
        Self {
            view,
            notes: Vec::new(),
            payments: Vec::new(),
            tip_height: 0,
        }
    }

    pub fn owns_pk(&self, pk: &DigestV1) -> Option<u32> {
        self.view.contains_pk(pk)
    }

    pub fn pk_for_idx(&self, idx: u32) -> Option<DigestV1> {
        self.view.address(idx).map(|address| address.pk)
    }

    pub fn bundle_for_idx(&self, idx: u32) -> Option<crate::AddressBundle> {
        self.view.address(idx).map(|address| crate::AddressBundle {
            pk: address.pk,
            ek_kem: address.ek,
        })
    }

    /// Build deterministic selection candidates from watch-only note metadata.
    /// No spending secret is required; `id` is the owning subaddress pk.
    pub fn coin_candidates_v1(&self, notes: &[(u32, u64, bool, bool)]) -> Vec<CoinCandidateV1> {
        let mut out = Vec::new();
        for (idx, value, confirmed, locked) in notes {
            if let Some(pk) = self.pk_for_idx(*idx) {
                out.push(CoinCandidateV1 {
                    id: pk,
                    value: *value,
                    spendable: *confirmed,
                    locked: *locked,
                });
            }
        }
        out
    }

    fn pseudo_scan_key(&self, address: &crate::mnemonic::ViewAddressV1) -> WalletKeys {
        WalletKeys {
            g_chain: [0u8; 64],
            g_pool1: self.view.g_pool1,
            // Watch-only scanning never derives a real nullifier; the zero sk
            // is only a required placeholder for the shared decoder.
            sk: [0u32; 4],
            pk: address.pk,
            kem: MlKemKeyPair {
                encapsulation_key: address.ek,
                decapsulation_key: address.dk,
            },
            ovk: self.view.ovk,
        }
    }

    /// Full-chain scanner from a `FullViewKey`: public coinbase outputs and
    /// Normal ciphertexts are decrypted for every owned subaddress; value-zero
    /// memo02 outputs produce payment history but never notes.
    pub fn scan_block(
        &mut self,
        block: &BlockBody,
        telemetry: &mut ScanTelemetry,
    ) -> Result<(), WalletError> {
        let g_pool1 = self.view.g_pool1;
        let height = block.header.height;
        if let Some(coinbase) = &block.coinbase {
            for (index, output) in coinbase.outputs.iter().enumerate() {
                telemetry.coinbase_outputs += 1;
                let Some(address) = self.view.addresses.iter().find(|a| a.pk == output.pk) else {
                    continue;
                };
                let commitment = note_commitment_v1(
                    &g_pool1,
                    output.value,
                    &output.pk,
                    &output.rho,
                    &output.rcm,
                )
                .map_err(|_| WalletError::InvalidMemo)?;
                self.notes.push(WatchNoteV1 {
                    idx: address.idx,
                    pk: output.pk,
                    value: output.value,
                    rho: output.rho,
                    rcm: output.rcm,
                    commitment,
                    created_height: height,
                    output_index: index as u8,
                    origin: NoteOrigin::Coinbase,
                });
            }
        }
        for entry in &block.transactions {
            if entry.kind().map_err(|_| WalletError::InvalidMemo)? != TxKind::Normal {
                continue;
            }
            let txid = entry.txid().map_err(|_| WalletError::InvalidMemo)?;
            for index in 0..2usize {
                let commitment = field_to_digest_v1(&entry.statement.cm_out[index]);
                let ciphertext = if index == 0 { &entry.ct0 } else { &entry.ct1 };
                for address in &self.view.addresses {
                    let scan_key = self.pseudo_scan_key(address);
                    let Ok(scanned) =
                        scan_key.scan_output_v1(&commitment, ciphertext, telemetry)
                    else {
                        continue;
                    };
                    if let Some(record) = &scanned.outgoing {
                        if verify_outgoing_record_against_tx_v1(
                            &g_pool1,
                            &self.view.ovk,
                            &scanned.self_rho,
                            &scanned.self_rcm,
                            record,
                            index as u8,
                            entry,
                        )
                        .is_err()
                        {
                            continue;
                        }
                    }
                    if let Some(note) = scanned.spendable {
                        self.notes.push(WatchNoteV1 {
                            idx: address.idx,
                            pk: note.pk,
                            value: note.value,
                            rho: note.rho,
                            rcm: note.rcm,
                            commitment: note.commitment,
                            created_height: height,
                            output_index: index as u8,
                            origin: NoteOrigin::Normal,
                        });
                    }
                    if let Some(record) = scanned.outgoing {
                        self.payments.push(WatchPaymentV1 {
                            txid,
                            height,
                            recipient_output_index: 1u8 - index as u8,
                            record,
                            ct0: entry.ct0,
                            ct1: entry.ct1,
                        });
                    }
                    break;
                }
            }
        }
        self.tip_height = self.tip_height.max(height);
        Ok(())
    }

    /// Scan the canonical chain currently held by `gram_storage` from genesis.
    pub fn scan_storage(&mut self, storage: &Storage) -> Result<(), WalletError> {
        let tip = storage.tip().map_err(|_| WalletError::CorruptState)?;
        let mut chain: Vec<BlockBody> = Vec::new();
        let mut cursor = tip.block_id;
        loop {
            let header = storage
                .header_by_id(&cursor)
                .map_err(|_| WalletError::CorruptState)?
                .ok_or(WalletError::CorruptState)?;
            let body = if header.height == 0 {
                BlockBody::genesis(header.clone())
            } else {
                storage
                    .block_by_id(&cursor)
                    .map_err(|_| WalletError::CorruptState)?
                    .ok_or(WalletError::CorruptState)?
            };
            let parent = header.parent_block_id;
            chain.push(body);
            if header.height == 0 {
                break;
            }
            cursor = parent;
        }
        chain.reverse();
        let mut telemetry = ScanTelemetry::default();
        for body in &chain {
            self.scan_block(body, &mut telemetry)?;
        }
        Ok(())
    }

    /// Watch-only notes that satisfy confirmation/maturity policy at the
    /// scanned tip. Nullifier spends cannot be derived without sk; callers
    /// needing exact unspent filtering use the full wallet. All notes here are
    /// returned as unlocked candidates.
    pub fn candidates_v1(&self, normal_threshold: u64) -> Vec<CoinCandidateV1> {
        let tip = self.tip_height;
        self.notes
            .iter()
            .filter(|note| {
                let spendable = match note.origin {
                    NoteOrigin::Normal => tip >= note.created_height
                        && tip - note.created_height + 1 >= normal_threshold,
                    NoteOrigin::Coinbase => {
                        let activation = note.created_height + 100;
                        if tip < activation {
                            false
                        } else {
                            let required = 6u64.max(normal_threshold);
                            tip - activation + 1 >= required
                        }
                    }
                };
                spendable && note.value > 0
            })
            .map(|note| CoinCandidateV1 {
                id: note.commitment,
                value: note.value,
                spendable: true,
                locked: false,
            })
            .collect()
    }
}

/// Offline signer: holds only the 25-word-derived master key and its chain
/// binding; it keeps no database, notes or spending-key cache.
pub struct ColdSignerV1 {
    g_chain: Hash,
    g_pool1: DigestV1,
    account: u32,
    birthday_week: u16,
    birthday_height: u64,
    master: Zeroizing<[u8; 32]>,
    ovk: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ColdSignerV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdSignerV1")
            .field("g_pool1", &self.g_pool1)
            .field("account", &self.account)
            .field("birthday_week", &self.birthday_week)
            .field("master", &"<redacted>")
            .field("ovk", &"<redacted>")
            .finish()
    }
}

impl ColdSignerV1 {
    /// Only a 25-word phrase (which embeds birthday week) is accepted.
    pub fn from_mnemonic_25_v1(
        phrase: &str,
        passphrase: &str,
        g_chain: Hash,
        account: u32,
    ) -> Result<Self, WalletError> {
        let parsed = parse_mnemonic_25_v1(phrase)?;
        let master = master_key_v1(phrase, passphrase, ARGON2_PRODUCTION_V1)?;
        let g_pool1 = gram_pow::hash_pool_v1(&g_chain);
        let ovk = ovk_from_master_v1(&master, account);
        Ok(Self {
            g_chain,
            g_pool1,
            account,
            birthday_week: parsed.birthday_week,
            birthday_height: parsed.birthday_height,
            master,
            ovk,
        })
    }

    pub fn g_chain(&self) -> Hash {
        self.g_chain
    }
    pub fn g_pool1(&self) -> DigestV1 {
        self.g_pool1
    }
    pub fn birthday_week(&self) -> u16 {
        self.birthday_week
    }
    pub fn birthday_height(&self) -> u64 {
        self.birthday_height
    }

    pub fn derive_pk_v1(&self, idx: u32) -> Result<DigestV1, WalletError> {
        let sk = crate::mnemonic::derive_subaddress_sk_v1(&self.master, self.account, idx)?;
        Ok(field_to_digest_v1(&hash_addr_v1(
            &digest_to_field_v1(&self.g_pool1)?,
            &words_to_field_v1(&sk)?,
        )))
    }

    pub fn address_bundle_v1(&self, idx: u32) -> Result<crate::AddressBundle, WalletError> {
        let view = self.derive_view_address_v1(idx)?;
        Ok(crate::AddressBundle {
            pk: view.pk,
            ek_kem: view.ek,
        })
    }

    pub fn full_view_key_v1(&self, gap: u32) -> Result<FullViewKeyV1, WalletError> {
        FullViewKeyV1::from_master_v1(
            &self.master,
            &self.g_pool1,
            self.birthday_week,
            self.account,
            gap,
        )
    }

    pub fn wallet_keys_v1(&self, idx: u32) -> Result<crate::WalletKeys, WalletError> {
        crate::mnemonic::wallet_keys_from_master_v1(
            &self.master,
            self.g_chain,
            self.account,
            idx,
        )
    }

    fn derive_input_sk_v1(&self, idx: u32) -> Result<Zeroizing<[u32; 4]>, WalletError> {
        crate::mnemonic::derive_subaddress_sk_v1(&self.master, self.account, idx)
    }

    fn build_signing_parts(
        &self,
        bundle: &UnsignedSpendBundleV1,
    ) -> Result<(TxProveRequestV1, ColdSignSummary), WalletError> {
        let reject = |message: &str| WalletError::ColdSignRejected(message.to_string());
        if bundle.g_pool1 != self.g_pool1 {
            return Err(reject("bundle g_pool1 mismatch"));
        }
        if bundle.inputs.is_empty() || bundle.inputs.len() > 2 {
            return Err(reject("bundle must carry one or two protocol inputs"));
        }
        if bundle.fee == 0 || bundle.fee > FEE_MAX {
            return Err(reject("fee outside [1, 2^32-1]"));
        }
        if bundle.recipient.value == 0 {
            return Err(reject("recipient value must be >= 1"));
        }
        if bundle.change.subaddr >= MAX_GAP_V1 {
            return Err(reject("change subaddress must be < 64"));
        }
        if !bundle.change.is_self {
            return Err(reject("change must be self-owned"));
        }
        for input in &bundle.inputs {
            if !input.is_dummy && input.subaddr >= MAX_GAP_V1 {
                return Err(reject("real input subaddress must be < 64"));
            }
        }
        encode_digest_v1(&bundle.recipient.pk).map_err(|_| reject("non-canonical recipient pk"))?;
        if bundle.recipient.memo.len() > 88 || bundle.recipient.memo.as_bytes().len() > 88 {
            return Err(reject("recipient memo exceeds 88 UTF-8 bytes"));
        }
        if ml_kem::encapsulate(&bundle.recipient.ek_kem, &[0u8; 32]).is_err() {
            return Err(reject("invalid recipient ML-KEM-1024 encapsulation key"));
        }
        // Anti-hijack: non-self change with value is rejected; every change
        // output commits to derive_pk(change.subaddr), never to a caller pk.
        if bundle.change.value > 0 && !bundle.change.is_self {
            return Err(reject("change with value must be self"));
        }
        let change_pk = self.derive_pk_v1(bundle.change.subaddr)?;
        let change_bundle = crate::AddressBundle {
            pk: change_pk,
            ek_kem: self
                .derive_view_address_v1(bundle.change.subaddr)?
                .ek,
        };
        let recipient_cm = note_commitment_v1(
            &self.g_pool1,
            bundle.recipient.value,
            &bundle.recipient.pk,
            &bundle.recipient.rho,
            &bundle.recipient.rcm,
        )
        .map_err(|_| reject("invalid recipient opening"))?;
        let change_cm = note_commitment_v1(
            &self.g_pool1,
            bundle.change.value,
            &change_pk,
            &bundle.change.rho,
            &bundle.change.rcm,
        )
        .map_err(|_| reject("invalid change opening"))?;

        let bundle_input_count = bundle.inputs.len();
        let mut effective_inputs: Vec<BundleInputV1> = bundle.inputs.clone();
        if effective_inputs.len() == 1 {
            // Protocol arity is two inputs. A single real input gets an
            // automatic fresh zero-value dummy input (never a note credit).
            effective_inputs.push(BundleInputV1 {
                is_dummy: true,
                subaddr: u32::MAX,
                value: 0,
                rho: [0u32; 4],
                rcm: [0u32; 4],
                pos_bits: [false; 32],
                siblings: [[0u32; 12]; 32],
            });
        }
        let mut witness_inputs: Vec<TxWitnessInputV1> = Vec::with_capacity(2);
        let mut input_subaddrs = Vec::with_capacity(2);
        let mut nullifiers: Vec<DigestV1> = Vec::with_capacity(2);
        let mut input_total: u128 = 0;
        for input in &effective_inputs {
            let g_field = digest_to_field_v1(&self.g_pool1)?;
            let (sk, pk, rho, rcm, value) = if input.is_dummy {
                if input.value != 0 {
                    return Err(reject("dummy input value must be zero"));
                }
                let dummy = fresh_dummy_input_v1(self.g_chain)?;
                (Zeroizing::new(dummy.sk), dummy.pk, dummy.rho, dummy.rcm, 0u64)
            } else {
                let sk = self.derive_input_sk_v1(input.subaddr)?;
                let pk = field_to_digest_v1(&hash_addr_v1(
                    &g_field,
                    &words_to_field_v1(&sk)?,
                ));
                (sk, pk, input.rho, input.rcm, input.value)
            };
            let sk_field = words_to_field_v1(&sk)?;
            let rho_field = words_to_field_v1(&rho)?;
            let cm = note_commitment_v1(
                &self.g_pool1,
                value,
                &pk,
                &rho,
                &rcm,
            )
            .map_err(|_| reject("invalid input opening"))?;
            let nf = field_to_digest_v1(&hash_nf_v1(&g_field, &sk_field, &rho_field));
            nullifiers.push(nf);
            if !input.is_dummy {
                let bits: [Val; 32] = std::array::from_fn(|level| Val::new(u32::from(input.pos_bits[level])));
                let mut siblings = [[Val::new(0); 12]; 32];
                for level in 0..32usize {
                    siblings[level] = digest_to_field_v1(&input.siblings[level])?;
                }
                let root = compute_merkle_root_v1(
                    &g_field,
                    &digest_to_field_v1(&cm)?,
                    &std::array::from_fn(|level| input.pos_bits[level]),
                    &siblings,
                );
                if field_to_digest_v1(&root) != bundle.anchor_root {
                    return Err(reject("real input Merkle path root mismatch"));
                }
                input_total = input_total
                    .checked_add(value as u128)
                    .ok_or_else(|| reject("input sum overflow"))?;
                let _ = bits;
            }
            if !input.is_dummy {
                input_subaddrs.push(input.subaddr);
            }
            let leaf_index = if input.is_dummy {
                None
            } else {
                let mut index = 0u64;
                for (level, bit) in input.pos_bits.iter().enumerate() {
                    if *bit {
                        index |= 1u64 << level;
                    }
                }
                Some(index)
            };
            witness_inputs.push(TxWitnessInputV1 {
                is_dummy: input.is_dummy,
                note: cm,
                value,
                pk,
                rho,
                rcm,
                sk: *sk,
                nullifier: nf,
                leaf_index,
                path: if input.is_dummy { [[0u32; 12]; 32] } else { input.siblings },
                root: bundle.anchor_root,
            });
        }
        let output_total = (bundle.recipient.value as u128)
            .checked_add(bundle.change.value as u128)
            .and_then(|sum| sum.checked_add(bundle.fee as u128))
            .ok_or_else(|| reject("output sum overflow"))?;
        if input_total != output_total {
            return Err(reject("value conservation failed"));
        }

        let (ct0, ct1, kind) = if let Some(openings) = &bundle.exit_openings {
            let expected_openings = [
                ExitOpeningV1 {
                    value: bundle.recipient.value,
                    pk: bundle.recipient.pk,
                    rho: bundle.recipient.rho,
                    rcm: bundle.recipient.rcm,
                },
                ExitOpeningV1 {
                    value: bundle.change.value,
                    pk: change_pk,
                    rho: bundle.change.rho,
                    rcm: bundle.change.rcm,
                },
            ];
            if *openings != expected_openings {
                return Err(reject("exit openings do not match bundle outputs"));
            }
            let ct0 = turnstile_exit_ciphertext_v1(&self.g_pool1, openings)
                .map_err(|_| reject("exit ciphertext construction failed"))?;
            let ct1 = [0u8; CT_V1_LEN];
            let exit_total = validate_turnstile_exit_v1(
                &self.g_pool1,
                &[recipient_cm, change_cm],
                openings,
                &ct0,
                &ct1,
            )
            .map_err(|_| reject("TurnstileExit validation failed"))?;
            if exit_total as u128
                != bundle.recipient.value as u128 + bundle.change.value as u128
            {
                return Err(reject("exit openings do not match bundle output values"));
            }
            (ct0, ct1, TxKind::TurnstileExit)
        } else {
            let recipient_bundle = crate::AddressBundle {
                pk: bundle.recipient.pk,
                ek_kem: bundle.recipient.ek_kem,
            };
            let recipient_memo = if bundle.recipient.memo.is_empty() {
                MemoV1::Empty
            } else {
                MemoV1::Utf8(bundle.recipient.memo.clone())
            };
            let seed = Zeroizing::new(os_random::<32>()?);
            let (enc0, shared_secret) = encrypt_note_v1_with_memo_with_seed_and_secret(
                &self.g_pool1,
                &recipient_bundle,
                bundle.recipient.value,
                &bundle.recipient.rho,
                &bundle.recipient.rcm,
                &recipient_memo,
                &seed,
            )?;
            let record = make_outgoing_record_v1(
                &self.g_pool1,
                &self.ovk,
                &bundle.change.rho,
                &bundle.change.rcm,
                &bundle.recipient.pk,
                bundle.recipient.value,
                &bundle.recipient.rho,
                &bundle.recipient.rcm,
                &shared_secret,
                bundle.recipient.memo.as_bytes(),
            )?;
            let ct1 = encrypt_outgoing_record_output_v1(
                &self.g_pool1,
                &change_bundle,
                bundle.change.value,
                &bundle.change.rho,
                &bundle.change.rcm,
                &record,
            )?
            .ciphertext;
            let ct0 = enc0.ciphertext;
            validate_normal_ciphertext_v1(&ct0)
                .map_err(|_| reject("internally built ct0 is not Normal v1"))?;
            validate_normal_ciphertext_v1(&ct1)
                .map_err(|_| reject("internally built ct1 is not Normal v1"))?;
            (ct0, ct1, TxKind::Normal)
        };

        // Construct the complete statement and native witness; relation_v1 is
        // the final canonical/field/path/conservation/ct-binding check.
        let g_field = digest_to_field_v1(&self.g_pool1)?;
        let ct_digest = gram_pow::ct_binding_digest_v1(&self.g_pool1, &ct0, &ct1)
            .map_err(|_| reject("ct digest failed"))?;
        let statement = StatementV1 {
            g_pool1: g_field,
            anchor_root: digest_to_field_v1(&bundle.anchor_root)?,
            nf: [
                digest_to_field_v1(&nullifiers[0])?,
                digest_to_field_v1(&nullifiers[1])?,
            ],
            cm_out: [
                digest_to_field_v1(&recipient_cm)?,
                digest_to_field_v1(&change_cm)?,
            ],
            fee: bundle.fee,
            ct_binding_digest: digest_to_field_v1(&ct_digest)?,
        };
        statement.validate().map_err(|_| reject("statement invalid"))?;
        let mut sk_fields = [[Val::new(0); 4]; 2];
        let mut rho_in = [[Val::new(0); 4]; 2];
        let mut rcm_in = [[Val::new(0); 4]; 2];
        let mut pk_in = [[Val::new(0); 12]; 2];
        let mut v_in = [[Val::new(0); 4]; 2];
        let mut is_dummy = [Val::new(0); 2];
        let mut pos_bits = [[Val::new(0); 32]; 2];
        let mut siblings = [[[Val::new(0); 12]; 32]; 2];
        for index in 0..2usize {
            let input = &witness_inputs[index];
            sk_fields[index] = words_to_field_v1(&input.sk)?;
            rho_in[index] = words_to_field_v1(&input.rho)?;
            rcm_in[index] = words_to_field_v1(&input.rcm)?;
            pk_in[index] = digest_to_field_v1(&input.pk)?;
            v_in[index] = value_limbs_v1(input.value);
            is_dummy[index] = Val::new(u32::from(input.is_dummy));
            if !input.is_dummy {
                for level in 0..32usize {
                    pos_bits[index][level] =
                        Val::new(u32::from(effective_inputs[index].pos_bits[level]));
                    siblings[index][level] = digest_to_field_v1(&input.path[level])?;
                }
            }
        }
        let witness = WitnessV1 {
            g_chain: self.g_chain,
            sk: sk_fields,
            rho_in,
            rcm_in,
            pk_in,
            v_in,
            is_dummy,
            pos_bits,
            siblings,
            pk_out: [
                digest_to_field_v1(&bundle.recipient.pk)?,
                digest_to_field_v1(&change_pk)?,
            ],
            rho_out: [
                words_to_field_v1(&bundle.recipient.rho)?,
                words_to_field_v1(&bundle.change.rho)?,
            ],
            rcm_out: [
                words_to_field_v1(&bundle.recipient.rcm)?,
                words_to_field_v1(&bundle.change.rcm)?,
            ],
            v_out: [
                value_limbs_v1(bundle.recipient.value),
                value_limbs_v1(bundle.change.value),
            ],
            fee: value_limbs_v1(bundle.fee),
            ct: [ct0.to_vec(), ct1.to_vec()],
        };
        relation_v1(&statement, &witness)
            .map_err(|error| reject(&format!("relation_v1 rejected bundle: {error:?}")))?;

        let inputs: [TxWitnessInputV1; 2] = witness_inputs
            .try_into()
            .map_err(|_| WalletError::InvalidColdBundle)?;
        let outputs: [TxOutputSpecV1; 2] = [
            TxOutputSpecV1 {
                value: bundle.recipient.value,
                pk: bundle.recipient.pk,
                rho: bundle.recipient.rho,
                rcm: bundle.recipient.rcm,
                commitment: recipient_cm,
                ciphertext: ct0,
            },
            TxOutputSpecV1 {
                value: bundle.change.value,
                pk: change_pk,
                rho: bundle.change.rho,
                rcm: bundle.change.rcm,
                commitment: change_cm,
                ciphertext: ct1,
            },
        ];
        let request = TxProveRequestV1 {
            g_chain: self.g_chain,
            g_pool1: self.g_pool1,
            kind,
            anchor_root: bundle.anchor_root,
            anchor_height: bundle.height,
            fee: bundle.fee,
            inputs,
            outputs,
        };
        let summary = ColdSignSummary {
            g_pool1: self.g_pool1,
            anchor_root: bundle.anchor_root,
            height: bundle.height,
            fee: bundle.fee,
            input_count: bundle_input_count as u8,
            input_subaddrs,
            recipient_pk: bundle.recipient.pk,
            recipient_ek_fingerprint: {
                let mut fp = [0u8; 32];
                fp.copy_from_slice(
                    &sha512(&[b"gram/v1/recipient-ek-fingerprint", &bundle.recipient.ek_kem])[..32],
                );
                fp
            },
            recipient_memo: bundle.recipient.memo.clone(),
            recipient_value: bundle.recipient.value,
            change_subaddr: bundle.change.subaddr,
            change_pk,
            change_value: bundle.change.value,
            change_is_self: bundle.change.is_self,
            is_exit: kind == TxKind::TurnstileExit,
            kind,
        };
        Ok((request, summary))
    }

    fn derive_view_address_v1(&self, idx: u32) -> Result<crate::mnemonic::ViewAddressV1, WalletError> {
        let derived = derive_subaddress_v1(&self.master, &self.g_pool1, self.account, idx)?;
        let kem = derived
            .kem
            .clone()
            .ok_or(WalletError::InvalidParams)?;
        Ok(crate::mnemonic::ViewAddressV1 {
            idx,
            pk: derived.pk,
            ek: kem.encapsulation_key,
            dk: kem.decapsulation_key,
        })
    }

    pub fn inspect(&self, bundle: &UnsignedSpendBundleV1) -> Result<ColdSignSummary, WalletError> {
        let (_request, summary) = self.build_signing_parts(bundle)?;
        Ok(summary)
    }

    /// Produce a finished `gram_storage::BlockTransaction` via the frozen real
    /// Plonky3 prover. `inspect`'s relation evaluation runs first.
    pub fn sign(
        &self,
        bundle: &UnsignedSpendBundleV1,
        prover: &RealSpendProverV1,
    ) -> Result<SignedTransactionBundleV1, WalletError> {
        self.sign_with_prover(bundle, prover)
    }

    /// Prover-generic entry point used by tests and alternate prover hosts.
    pub fn sign_with_prover(
        &self,
        bundle: &UnsignedSpendBundleV1,
        prover: &dyn TxProver,
    ) -> Result<SignedTransactionBundleV1, WalletError> {
        let (request, summary) = self.build_signing_parts(bundle)?;
        let transaction = prover
            .prove(&request)
            .map_err(|error| WalletError::ColdSignRejected(error.to_string()))?;
        Ok(SignedTransactionBundleV1 {
            transaction,
            summary,
        })
    }
}

// ---------------------------------------------------------------------------
// Canonical checksummed UnsignedSpendBundleV1 codec
// ---------------------------------------------------------------------------

fn put_words(out: &mut Vec<u8>, words: &[u32; 4]) {
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

fn put_digest(out: &mut Vec<u8>, digest: &DigestV1) -> Result<(), WalletError> {
    let bytes = encode_digest_v1(digest).map_err(|_| WalletError::InvalidColdBundle)?;
    out.extend_from_slice(&bytes);
    Ok(())
}

struct Cur<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], WalletError> {
        let end = self.at.checked_add(len).ok_or(WalletError::InvalidColdBundle)?;
        if end > self.bytes.len() {
            return Err(WalletError::InvalidColdBundle);
        }
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, WalletError> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, WalletError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WalletError::InvalidColdBundle),
        }
    }
    fn u32(&mut self) -> Result<u32, WalletError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, WalletError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn words(&mut self) -> Result<[u32; 4], WalletError> {
        let mut words = [0u32; 4];
        for word in words.iter_mut() {
            *word = self.u32()?;
            if *word >= gram_pow::KOALA_BEAR_MODULUS {
                return Err(WalletError::InvalidColdBundle);
            }
        }
        Ok(words)
    }
    fn digest(&mut self) -> Result<DigestV1, WalletError> {
        decode_digest_v1(self.take(48)?).map_err(|_| WalletError::InvalidColdBundle)
    }
}

impl UnsignedSpendBundleV1 {
    pub fn encode(&self) -> Result<Vec<u8>, WalletError> {
        if self.inputs.len() > 2 {
            return Err(WalletError::InvalidColdBundle);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(UNSIGNED_BUNDLE_MAGIC_V1);
        payload.push(UNSIGNED_BUNDLE_VERSION_V1);
        put_digest(&mut payload, &self.g_pool1)?;
        put_digest(&mut payload, &self.anchor_root)?;
        payload.extend_from_slice(&self.height.to_le_bytes());
        payload.extend_from_slice(&self.fee.to_le_bytes());
        payload.push(self.inputs.len() as u8);
        for input in &self.inputs {
            payload.push(u8::from(input.is_dummy));
            payload.extend_from_slice(&input.subaddr.to_le_bytes());
            payload.extend_from_slice(&input.value.to_le_bytes());
            put_words(&mut payload, &input.rho);
            put_words(&mut payload, &input.rcm);
            for bit in input.pos_bits {
                payload.push(u8::from(bit));
            }
            for sibling in &input.siblings {
                put_digest(&mut payload, sibling)?;
            }
        }
        put_digest(&mut payload, &self.recipient.pk)?;
        payload.extend_from_slice(&self.recipient.ek_kem);
        payload.extend_from_slice(&self.recipient.value.to_le_bytes());
        put_words(&mut payload, &self.recipient.rho);
        put_words(&mut payload, &self.recipient.rcm);
        if self.recipient.memo.len() > 88 {
            return Err(WalletError::InvalidColdBundle);
        }
        payload.push(self.recipient.memo.len() as u8);
        payload.extend_from_slice(self.recipient.memo.as_bytes());
        payload.push(u8::from(self.change.is_self));
        payload.extend_from_slice(&self.change.subaddr.to_le_bytes());
        payload.extend_from_slice(&self.change.value.to_le_bytes());
        put_words(&mut payload, &self.change.rho);
        put_words(&mut payload, &self.change.rcm);
        match &self.exit_openings {
            None => payload.push(0),
            Some(openings) => {
                payload.push(1);
                payload.extend_from_slice(
                    &gram_pow::encode_exit_openings_v1(openings)
                        .map_err(|_| WalletError::InvalidColdBundle)?,
                );
            }
        }
        let checksum = sha512(&[UNSIGNED_BUNDLE_CHECKSUM_DOMAIN_V1, &payload]);
        payload.extend_from_slice(&checksum[..UNSIGNED_BUNDLE_CHECKSUM_LEN_V1]);
        Ok(payload)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() < 8 + 1 + 48 + 48 + 8 + 8 + 1 + UNISGNED_CHECK_MIN_SUFFIX
            || &bytes[..8] != UNSIGNED_BUNDLE_MAGIC_V1
        {
            return Err(WalletError::InvalidColdBundle);
        }
        let checksum_at = bytes
            .len()
            .checked_sub(UNSIGNED_BUNDLE_CHECKSUM_LEN_V1)
            .ok_or(WalletError::InvalidColdBundle)?;
        let (payload, checksum) = bytes.split_at(checksum_at);
        let expected = sha512(&[UNSIGNED_BUNDLE_CHECKSUM_DOMAIN_V1, payload]);
        if checksum != &expected[..UNSIGNED_BUNDLE_CHECKSUM_LEN_V1] {
            return Err(WalletError::InvalidColdBundle);
        }
        let mut cur = Cur { bytes: payload, at: 0 };
        let magic = cur.take(8)?;
        if magic != UNSIGNED_BUNDLE_MAGIC_V1 || cur.u8()? != UNSIGNED_BUNDLE_VERSION_V1 {
            return Err(WalletError::InvalidColdBundle);
        }
        let g_pool1 = cur.digest()?;
        let anchor_root = cur.digest()?;
        let height = cur.u64()?;
        let fee = cur.u64()?;
        let input_count = cur.u8()? as usize;
        if input_count > 2 {
            return Err(WalletError::InvalidColdBundle);
        }
        let mut inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            let is_dummy = cur.bool()?;
            let subaddr = cur.u32()?;
            let value = cur.u64()?;
            let rho = cur.words()?;
            let rcm = cur.words()?;
            let mut pos_bits = [false; 32];
            for bit in pos_bits.iter_mut() {
                *bit = cur.bool()?;
            }
            let mut siblings = [[0u32; 12]; 32];
            for sibling in siblings.iter_mut() {
                *sibling = cur.digest()?;
            }
            inputs.push(BundleInputV1 {
                is_dummy,
                subaddr,
                value,
                rho,
                rcm,
                pos_bits,
                siblings,
            });
            if !is_dummy && subaddr >= MAX_GAP_V1 {
                return Err(WalletError::InvalidColdBundle);
            }
        }
        let recipient_pk = cur.digest()?;
        let mut ek_kem = [0u8; gram_crypto::ML_KEM_1024_PUBLIC_KEY_LEN];
        ek_kem.copy_from_slice(cur.take(gram_crypto::ML_KEM_1024_PUBLIC_KEY_LEN)?);
        if ml_kem::encapsulate(&ek_kem, &[0u8; 32]).is_err() {
            return Err(WalletError::InvalidColdBundle);
        }
        let recipient_value = cur.u64()?;
        let recipient_rho = cur.words()?;
        let recipient_rcm = cur.words()?;
        let memo_len = cur.u8()? as usize;
        if memo_len > 88 {
            return Err(WalletError::InvalidColdBundle);
        }
        let recipient_memo = std::str::from_utf8(cur.take(memo_len)?)
            .map_err(|_| WalletError::InvalidColdBundle)?
            .to_string();
        let recipient = BundleRecipientV1 {
            pk: recipient_pk,
            ek_kem,
            value: recipient_value,
            rho: recipient_rho,
            rcm: recipient_rcm,
            memo: recipient_memo,
        };
        let change = BundleChangeV1 {
            is_self: cur.bool()?,
            subaddr: cur.u32()?,
            value: cur.u64()?,
            rho: cur.words()?,
            rcm: cur.words()?,
        };
        if change.subaddr >= MAX_GAP_V1 {
            return Err(WalletError::InvalidColdBundle);
        }
        if !change.is_self {
            return Err(WalletError::InvalidColdBundle);
        }
        let exit_openings = match cur.u8()? {
            0 => None,
            1 => {
                let bytes = cur.take(gram_pow::EXIT_OPENINGS_V1_LEN)?;
                Some(
                    decode_exit_openings_v1(bytes)
                        .map_err(|_| WalletError::InvalidColdBundle)?,
                )
            }
            _ => return Err(WalletError::InvalidColdBundle),
        };
        if cur.at != payload.len() {
            return Err(WalletError::InvalidColdBundle);
        }
        Ok(Self {
            g_pool1,
            anchor_root,
            height,
            fee,
            inputs,
            recipient,
            change,
            exit_openings,
        })
    }
}

/// Remaining fixed suffix after the input count: recipient(112) + change(81)
/// + ct0/ct1(3704) + exit flag(1) + checksum(8).
const UNISGNED_CHECK_MIN_SUFFIX: usize =
    48 + 1568 + 8 + 16 + 16 + 1 + 1 + 4 + 8 + 16 + 16 + 1 + 8;

impl ColdSignSummary {
    /// True when the canonical anti-hijack change result is self-owned and the
    /// signer is not paying a non-self change output.
    pub fn change_is_safe(&self) -> bool {
        self.change_value == 0 || self.change_is_self
    }
}

/// Convenience constant so callers can label standard consolidation plans.
pub fn default_consolidation_fee_v1() -> u64 {
    FeeTier::Standard.fee()
}
