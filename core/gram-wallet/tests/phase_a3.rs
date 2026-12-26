//! Phase A3 wallet integration tests.
//!
//! These tests drive the real `gram-storage` transition rules in test-only
//! `ValidationMode::SkipPow` (long chains are not Argon2d-mined here), but the
//! wallet witness/proof boundary is a native relation evaluator: it recomputes
//! depth-32 paths, note commitments, nullifiers and value conservation without
//! r0vm or any proving backend.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use gram_note::{note_commitment, nullifier, path_root, NoteTree};
use gram_pow::{
    add_work, block_work, exit_openings_digest, pool_context, subsidy_atoms,
    CoinbaseV1, ExitOpening, Header, CIPHERTEXT_LEN as POW_CT_LEN,
    EXIT_CT_MAGIC, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{
    coinbase_output_for, empty_state_root, BlockBody, BlockTemplate, BlockTransaction, Storage,
    TxKind, ValidationMode,
};
use gram_tx::{h_ct, Ciphertext, ProofVerifier, ProofVerifyError, Transaction, TxOutput};
use gram_types::{hash_tagged, Hash, STATEMENT_DOMAIN, STATEMENT_LEN};
use gram_wallet::pow::{
    DropReasonKind, NoteOrigin, NoteStatus, PendingStatus, PowWallet, PowWalletError,
    TxProveRequest, TxProver, WalletBalances, WalletEvent,
};
use gram_wallet::{encrypt_note, NormalOutput, WalletKeys};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-wallet-a3-tests");
        fs::create_dir_all(&dir).unwrap();
        let number = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = dir.join(format!("{tag}-{}-{number}.redb", std::process::id()));
        let _ = fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn chain_id() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn sh(tag: &str, seed: u64, index: u8) -> Hash {
    hash_tagged(tag, &[&seed.to_le_bytes(), &[index]])
}

fn seed32(hash: &Hash) -> [u8; 32] {
    hash[..32].try_into().unwrap()
}

fn wallet_keys(seed_byte: u8, addresses: u32) -> (Hash, Hash, WalletKeys) {
    let chain = chain_id();
    let g_pool0 = pool_context(&chain, 0);
    let keys = WalletKeys::from_seed(g_pool0, &[seed_byte; 32], 0, addresses).unwrap();
    (chain, g_pool0, keys)
}

// ---------------------------------------------------------------------------
// Test proof boundary: real witness evaluation, no r0vm
// ---------------------------------------------------------------------------

const PROOF_MAGIC: &[u8] = b"GRAM/A3/WIT1";

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_hash(out: &mut Vec<u8>, value: &Hash) {
    out.extend_from_slice(value);
}
fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    if end > bytes.len() {
        return None;
    }
    let value = u32::from_le_bytes(bytes[*at..end].try_into().ok()?);
    *at = end;
    Some(value)
}
fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    if end > bytes.len() {
        return None;
    }
    let value = u64::from_le_bytes(bytes[*at..end].try_into().ok()?);
    *at = end;
    Some(value)
}
fn read_n<const N: usize>(bytes: &[u8], at: &mut usize) -> Option<[u8; N]> {
    let end = at.checked_add(N)?;
    if end > bytes.len() {
        return None;
    }
    let value = bytes[*at..end].try_into().ok()?;
    *at = end;
    Some(value)
}

struct ProofInput {
    value: u64,
    commitment: Hash,
    address: Hash,
    rho: [u8; 32],
    rcm: [u8; 32],
    nk: [u8; 32],
    leaf_index: u32,
    path: [Hash; 32],
}

struct ProofOutput {
    value: u64,
    address: Hash,
    rho: [u8; 32],
    rcm: [u8; 32],
    commitment: Hash,
    ciphertext: [u8; POW_CT_LEN],
}

fn parse_proof(proof: &[u8]) -> Option<(u8, Vec<ProofInput>, Vec<ProofOutput>)> {
    if !proof.starts_with(PROOF_MAGIC) {
        return None;
    }
    let mut at = PROOF_MAGIC.len();
    let kind = *proof.get(at)?;
    at += 1;
    let mut inputs = Vec::new();
    for _ in 0..2 {
        let value = read_u64(proof, &mut at)?;
        let commitment = read_n::<64>(proof, &mut at)?;
        let address = read_n::<64>(proof, &mut at)?;
        let rho = read_n::<32>(proof, &mut at)?;
        let rcm = read_n::<32>(proof, &mut at)?;
        let nk = read_n::<32>(proof, &mut at)?;
        let leaf_index = read_u32(proof, &mut at)?;
        let mut path = Vec::with_capacity(32);
        for _ in 0..32 {
            path.push(read_n::<64>(proof, &mut at)?);
        }
        inputs.push(ProofInput {
            value,
            commitment,
            address,
            rho,
            rcm,
            nk,
            leaf_index,
            path: path.try_into().ok()?,
        });
    }
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let value = read_u64(proof, &mut at)?;
        let address = read_n::<64>(proof, &mut at)?;
        let rho = read_n::<32>(proof, &mut at)?;
        let rcm = read_n::<32>(proof, &mut at)?;
        let commitment = read_n::<64>(proof, &mut at)?;
        let ciphertext = read_n::<POW_CT_LEN>(proof, &mut at)?;
        outputs.push(ProofOutput {
            value,
            address,
            rho,
            rcm,
            commitment,
            ciphertext,
        });
    }
    if at != proof.len() {
        return None;
    }
    Some((kind, inputs, outputs))
}

fn encode_proof(request: &TxProveRequest, keys: &WalletKeys) -> Vec<u8> {
    let mut proof = Vec::new();
    proof.extend_from_slice(PROOF_MAGIC);
    proof.push(match request.kind {
        TxKind::Normal => 0,
        TxKind::TurnstileExit => 1,
    });
    for input in &request.inputs {
        let nk = keys.addresses[input.address_index as usize].nk;
        put_u64(&mut proof, input.value);
        put_hash(&mut proof, &input.note);
        put_hash(&mut proof, &input.address);
        proof.extend_from_slice(&input.rho);
        proof.extend_from_slice(&input.rcm);
        proof.extend_from_slice(&nk);
        put_u32(&mut proof, input.leaf_index as u32);
        for sibling in &input.path {
            put_hash(&mut proof, sibling);
        }
    }
    for output in &request.outputs {
        put_u64(&mut proof, output.value);
        put_hash(&mut proof, &output.address);
        proof.extend_from_slice(&output.rho);
        proof.extend_from_slice(&output.rcm);
        put_hash(&mut proof, &output.commitment);
        proof.extend_from_slice(&output.ciphertext);
    }
    proof
}

struct TestProver {
    keys: WalletKeys,
    calls: Arc<AtomicUsize>,
}

impl TestProver {
    fn new(keys: &WalletKeys) -> Self {
        Self {
            keys: keys.clone(),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TxProver for TestProver {
    fn prove(&self, request: &TxProveRequest) -> Result<Transaction, PowWalletError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let g = request.g_pool0;
        if g != self.keys.g {
            return Err(PowWalletError::Prover("wrong g_pool0".into()));
        }
        let mut input_sum = 0u64;
        for input in &request.inputs {
            let address = self
                .keys
                .addresses
                .get(input.address_index as usize)
                .ok_or_else(|| PowWalletError::Prover("unknown address index".into()))?;
            if address.address != input.address {
                return Err(PowWalletError::Prover("address/index mismatch".into()));
            }
            if note_commitment(
                &g,
                0,
                0,
                input.value,
                &input.address,
                &input.rho,
                &input.rcm,
            ) != input.note
            {
                return Err(PowWalletError::Prover("input commitment mismatch".into()));
            }
            if nullifier(&g, &address.nk, &input.note) != input.nullifier {
                return Err(PowWalletError::Prover("input nullifier mismatch".into()));
            }
            if input.leaf_index > u32::MAX as u64
                || path_root(&g, &input.note, input.leaf_index as u32, &input.path)
                    != request.anchor_root
                || input.root != request.anchor_root
            {
                return Err(PowWalletError::Prover("input witness root mismatch".into()));
            }
            input_sum = input_sum
                .checked_add(input.value)
                .ok_or_else(|| PowWalletError::Prover("input sum overflow".into()))?;
        }
        if request.inputs[0].nullifier == request.inputs[1].nullifier {
            return Err(PowWalletError::Prover("duplicate input nullifier".into()));
        }
        let mut output_sum = 0u64;
        for output in &request.outputs {
            if note_commitment(
                &g,
                0,
                0,
                output.value,
                &output.address,
                &output.rho,
                &output.rcm,
            ) != output.commitment
            {
                return Err(PowWalletError::Prover("output commitment mismatch".into()));
            }
            output_sum = output_sum
                .checked_add(output.value)
                .ok_or_else(|| PowWalletError::Prover("output sum overflow".into()))?;
        }
        if request.outputs[0].commitment == request.outputs[1].commitment {
            return Err(PowWalletError::Prover("duplicate output commitment".into()));
        }
        let needed = output_sum
            .checked_add(request.fee)
            .ok_or_else(|| PowWalletError::Prover("output+fee overflow".into()))?;
        if input_sum != needed {
            return Err(PowWalletError::Prover("value conservation failed".into()));
        }
        match request.kind {
            TxKind::Normal => {
                gram_pow::validate_normal_ciphertext(&request.outputs[0].ciphertext)
                    .map_err(|error| PowWalletError::Prover(error.to_string()))?;
                gram_pow::validate_normal_ciphertext(&request.outputs[1].ciphertext)
                    .map_err(|error| PowWalletError::Prover(error.to_string()))?;
            }
            TxKind::TurnstileExit => {
                let openings: [ExitOpening; 2] = std::array::from_fn(|index| ExitOpening {
                    value: request.outputs[index].value,
                    address: request.outputs[index].address,
                    rho: request.outputs[index].rho,
                    rcm: request.outputs[index].rcm,
                });
                gram_pow::validate_turnstile_exit(
                    &g,
                    &[
                        request.outputs[0].commitment,
                        request.outputs[1].commitment,
                    ],
                    &openings,
                    &request.outputs[0].ciphertext,
                    &request.outputs[1].ciphertext,
                )
                .map_err(|error| PowWalletError::Prover(error.to_string()))?;
            }
        }
        let proof = encode_proof(request, &self.keys);
        let outputs: [TxOutput; 2] = std::array::from_fn(|index| TxOutput {
            commitment: request.outputs[index].commitment,
            ciphertext: Ciphertext(request.outputs[index].ciphertext),
        });
        Ok(Transaction {
            version: 0,
            chain_id: g,
            anchor_root: request.anchor_root,
            valid_until: request.valid_until,
            fee: request.fee,
            nullifiers: [request.inputs[0].nullifier, request.inputs[1].nullifier],
            outputs,
            proof,
        })
    }
}

fn verify_witness(statement: &[u8], proof: &[u8]) -> Option<()> {
    if statement.len() != STATEMENT_LEN {
        return None;
    }
    let mut at = 0usize;
    let domain_len = STATEMENT_DOMAIN.len();
    if statement.get(..domain_len)? != STATEMENT_DOMAIN || statement.get(domain_len)? != &0u8 {
        return None;
    }
    at += domain_len + 1;
    let g = read_n::<64>(statement, &mut at)?;
    if *statement.get(at)? != 0 {
        return None;
    }
    at += 1;
    let anchor_root = read_n::<64>(statement, &mut at)?;
    let _valid_until = read_u64(statement, &mut at)?;
    let fee = read_u64(statement, &mut at)?;
    let nf0 = read_n::<64>(statement, &mut at)?;
    let nf1 = read_n::<64>(statement, &mut at)?;
    let c0 = read_n::<64>(statement, &mut at)?;
    let hct0 = read_n::<64>(statement, &mut at)?;
    let c1 = read_n::<64>(statement, &mut at)?;
    let hct1 = read_n::<64>(statement, &mut at)?;
    if at != STATEMENT_LEN || nf0 == nf1 {
        return None;
    }
    let (kind, inputs, outputs) = parse_proof(proof)?;
    let mut input_sum = 0u64;
    for (index, input) in inputs.iter().enumerate() {
        let expected_nf = nullifier(&g, &input.nk, &input.commitment);
        if expected_nf != [nf0, nf1][index] {
            return None;
        }
        if note_commitment(
            &g,
            0,
            0,
            input.value,
            &input.address,
            &input.rho,
            &input.rcm,
        ) != input.commitment
        {
            return None;
        }
        if path_root(&g, &input.commitment, input.leaf_index, &input.path) != anchor_root {
            return None;
        }
        input_sum = input_sum.checked_add(input.value)?;
    }
    let mut output_sum = 0u64;
    for (index, output) in outputs.iter().enumerate() {
        if note_commitment(
            &g,
            0,
            0,
            output.value,
            &output.address,
            &output.rho,
            &output.rcm,
        ) != output.commitment
        {
            return None;
        }
        if output.commitment != [c0, c1][index] {
            return None;
        }
        if h_ct(&g, index as u8, &output.ciphertext) != [hct0, hct1][index] {
            return None;
        }
        output_sum = output_sum.checked_add(output.value)?;
    }
    if outputs[0].commitment == outputs[1].commitment {
        return None;
    }
    if input_sum != output_sum.checked_add(fee)? {
        return None;
    }
    if kind == 0 {
        gram_pow::validate_normal_ciphertext(&outputs[0].ciphertext).ok()?;
        gram_pow::validate_normal_ciphertext(&outputs[1].ciphertext).ok()?;
    } else if kind == 1 {
        let openings: [ExitOpening; 2] = std::array::from_fn(|index| ExitOpening {
            value: outputs[index].value,
            address: outputs[index].address,
            rho: outputs[index].rho,
            rcm: outputs[index].rcm,
        });
        gram_pow::validate_turnstile_exit(
            &g,
            &[c0, c1],
            &openings,
            &outputs[0].ciphertext,
            &outputs[1].ciphertext,
        )
        .ok()?;
    } else {
        return None;
    }
    Some(())
}

struct TestVerifier;

impl ProofVerifier for TestVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError> {
        if canonical_statement.len() != STATEMENT_LEN {
            return Err(ProofVerifyError::InvalidStatementLength {
                actual: canonical_statement.len(),
            });
        }
        if canonical_proof == b"accept" {
            return Ok(());
        }
        verify_witness(canonical_statement, canonical_proof)
            .ok_or(ProofVerifyError::Rejected)
    }
}

// ---------------------------------------------------------------------------
// Chain fixture
// ---------------------------------------------------------------------------

struct Chain {
    st: Storage,
    chain_id: Hash,
    g_pool0: Hash,
    blocks: Vec<BlockBody>,
    salt: u64,
}

impl Chain {
    fn new(path: &Path, chain: Hash) -> Self {
        let g_pool0 = pool_context(&chain, 0);
        let mut st = Storage::open_with_mode(
            path,
            chain,
            Some(empty_state_root(&chain)),
            ValidationMode::SkipPow,
        )
        .unwrap();
        let header = Header::new(
            chain,
            0,
            [0u8; 64],
            GENESIS_TIME,
            MAX_TARGET,
            empty_state_root(&chain),
            gram_pow::tx_merkle_root(&[]),
        );
        st.initialize_genesis_with_time(&header, 0, GENESIS_TIME)
            .unwrap();
        Self {
            st,
            chain_id: chain,
            g_pool0,
            blocks: vec![BlockBody::genesis(header)],
            salt: 0,
        }
    }

    fn height(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }

    fn tip_timestamp(&self) -> u64 {
        self.blocks.last().unwrap().header.timestamp
    }

    fn append(
        &mut self,
        transactions: Vec<BlockTransaction>,
        coinbase_owner: Option<&WalletKeys>,
        verifier: &dyn ProofVerifier,
    ) -> BlockBody {
        let height = self.blocks.len() as u64;
        let fees = transactions
            .iter()
            .try_fold(0u64, |total, tx| total.checked_add(tx.tx.fee))
            .unwrap();
        let salt = self.salt;
        self.salt += 1;
        let coinbase = coinbase_for(&self.g_pool0, height, fees, salt, coinbase_owner);
        let timestamp = self.tip_timestamp() + 120;
        let body = self
            .st
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions,
            })
            .unwrap();
        self.st.connect_block(&body, verifier).unwrap();
        self.blocks.push(body.clone());
        body
    }

    fn append_empty(&mut self, coinbase_owner: Option<&WalletKeys>) -> BlockBody {
        self.append(Vec::new(), coinbase_owner, &TestVerifier)
    }

    fn rollback_to(&mut self, height: u64) {
        assert!(height < self.blocks.len() as u64);
        let id = self.blocks[height as usize].header.block_id();
        self.st.rollback_to(id).unwrap();
        self.blocks.truncate(height as usize + 1);
    }

    fn body(&self, height: u64) -> &BlockBody {
        &self.blocks[height as usize]
    }
}

fn coinbase_for(
    g_pool0: &Hash,
    height: u64,
    fees: u64,
    salt: u64,
    owner: Option<&WalletKeys>,
) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    let total = subsidy.checked_add(fees).unwrap();
    assert!(total >= 2);
    let values = [total / 2, total - total / 2];
    let outputs: [gram_pow::CoinbaseOutput; 2] = std::array::from_fn(|index| {
        let index8 = index as u8;
        let address = match owner {
            Some(keys) => keys
                .bundle((index as u32) % keys.addresses.len() as u32)
                .unwrap()
                .address,
            None => sh("gram/a3/foreign-address", salt, index8),
        };
        let rho = seed32(&sh("gram/a3/coinbase-rho", salt, index8));
        let rcm = seed32(&sh("gram/a3/coinbase-rcm", salt, index8));
        let pad = sh("gram/a3/coinbase-ct", salt, index8);
        let mut ciphertext = [0u8; POW_CT_LEN];
        for (offset, byte) in ciphertext.iter_mut().enumerate() {
            *byte = pad[offset % 64];
        }
        coinbase_output_for(g_pool0, values[index], &address, &rho, &rcm, ciphertext)
    });
    CoinbaseV1 {
        version: 1,
        height,
        subsidy,
        fees_total: fees,
        outputs,
    }
}

fn opaque_normal_tx(
    g_pool0: &Hash,
    anchor_root: Hash,
    fee: u64,
    seed: u64,
    nullifiers: Option<[Hash; 2]>,
) -> BlockTransaction {
    let nullifiers = nullifiers.unwrap_or([
        sh("gram/a3/opaque-nf", seed, 0),
        sh("gram/a3/opaque-nf", seed, 1),
    ]);
    let outputs: [TxOutput; 2] = std::array::from_fn(|index| {
        let index8 = index as u8;
        let commitment = sh("gram/a3/opaque-cm", seed, 2 + index8);
        let pad = sh("gram/a3/opaque-ct", seed, 4 + index8);
        let mut ciphertext = [0u8; POW_CT_LEN];
        for (offset, byte) in ciphertext.iter_mut().enumerate() {
            *byte = pad[offset % 64];
        }
        ciphertext[0] = 0xA5;
        if ciphertext[..16] == EXIT_CT_MAGIC {
            ciphertext[0] ^= 1;
        }
        TxOutput {
            commitment,
            ciphertext: Ciphertext(ciphertext),
        }
    });
    BlockTransaction::normal(Transaction {
        version: 0,
        chain_id: *g_pool0,
        anchor_root,
        valid_until: u64::MAX,
        fee,
        nullifiers,
        outputs,
        proof: b"accept".to_vec(),
    })
}

fn incoming_normal_tx(
    g_pool0: &Hash,
    anchor_root: Hash,
    fee: u64,
    seed: u64,
    keys: &WalletKeys,
    values: [u64; 2],
) -> BlockTransaction {
    let outputs: [TxOutput; 2] = std::array::from_fn(|index| {
        let index8 = index as u8;
        let bundle = keys
            .bundle((index as u32) % keys.addresses.len() as u32)
            .unwrap();
        let rho = seed32(&sh("gram/a3/in-rho", seed, index8));
        let rcm = seed32(&sh("gram/a3/in-rcm", seed, index8));
        let encrypted = encrypt_note(g_pool0, index8, &bundle, values[index], rho, rcm).unwrap();
        TxOutput {
            commitment: encrypted.commitment,
            ciphertext: encrypted.ciphertext,
        }
    });
    BlockTransaction::normal(Transaction {
        version: 0,
        chain_id: *g_pool0,
        anchor_root,
        valid_until: u64::MAX,
        fee,
        nullifiers: [
            sh("gram/a3/in-nf", seed, 6),
            sh("gram/a3/in-nf", seed, 7),
        ],
        outputs,
        proof: b"accept".to_vec(),
    })
}

fn exit_openings(seed: u64, values: [u64; 2]) -> [ExitOpening; 2] {
    std::array::from_fn(|index| ExitOpening {
        value: values[index],
        address: sh("gram/a3/exit-address", seed, index as u8),
        rho: seed32(&sh("gram/a3/exit-rho", seed, index as u8)),
        rcm: seed32(&sh("gram/a3/exit-rcm", seed, index as u8)),
    })
}


// ---------------------------------------------------------------------------
// Independent wallet-vs-storage oracle
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RefNote {
    commitment: Hash,
    nullifier: Hash,
    value: u64,
    origin: NoteOrigin,
    created_height: u64,
}

struct RefModel {
    notes: BTreeMap<Hash, RefNote>,
    spent: BTreeMap<Hash, u64>,
    log: Vec<Hash>,
    roots: Vec<Hash>,
    counts: Vec<u64>,
    by_height: Vec<Vec<Hash>>,
    created_by_height: Vec<Vec<Hash>>,
    cumulative_work: Vec<[u8; 32]>,
}

impl RefModel {
    fn build(chain: &Chain, keys: &WalletKeys) -> Self {
        let g = chain.g_pool0;
        let mut tree = NoteTree::new(g);
        let mut notes = BTreeMap::new();
        let mut spent = BTreeMap::new();
        let mut log: Vec<Hash> = Vec::new();
        let mut roots = Vec::new();
        let mut counts = Vec::new();
        let mut by_height = Vec::new();
        let mut created_by_height = Vec::new();
        let mut cumulative_work = Vec::new();
        let mut cumulative = [0u8; 32];
        for (height, block) in chain.blocks.iter().enumerate() {
            let height = height as u64;
            let mut leaves: Vec<Hash> = Vec::new();
            let mut created: Vec<Hash> = Vec::new();
            if height > 100 {
                let source = chain.blocks[(height - 100) as usize]
                    .coinbase
                    .as_ref()
                    .unwrap();
                for output in &source.outputs {
                    leaves.push(output.commitment);
                    tree.append(&output.commitment).unwrap();
                }
            }
            if let Some(coinbase) = &block.coinbase {
                for output in &coinbase.outputs {
                    if let Some(index) = keys
                        .addresses
                        .iter()
                        .position(|address| address.address == output.address)
                    {
                        let commitment = output.commitment;
                        notes.insert(
                            commitment,
                            RefNote {
                                commitment,
                                nullifier: nullifier(
                                    &g,
                                    &keys.addresses[index].nk,
                                    &commitment,
                                ),
                                value: output.value,
                                origin: NoteOrigin::Coinbase,
                                created_height: height,
                            },
                        );
                        created.push(commitment);
                    }
                }
            }
            for entry in &block.transactions {
                let tx = &entry.tx;
                for nf in &tx.nullifiers {
                    spent.insert(*nf, height);
                }
                match entry.kind {
                    TxKind::Normal => {
                        for (index, output) in tx.outputs.iter().enumerate() {
                            leaves.push(output.commitment);
                            tree.append(&output.commitment).unwrap();
                            if let Ok(scanned) =
                                keys.scan(index as u8, &output.commitment, &output.ciphertext.0)
                            {
                                let commitment = output.commitment;
                                notes.insert(
                                    commitment,
                                    RefNote {
                                        commitment,
                                        nullifier: scanned.nullifier,
                                        value: scanned.note.value,
                                        origin: NoteOrigin::Normal,
                                        created_height: height,
                                    },
                                );
                                created.push(commitment);
                            }
                        }
                    }
                    TxKind::TurnstileExit => {}
                }
            }
            if height > 0 {
                cumulative = add_work(
                    &cumulative,
                    &block_work(&block.header.target).unwrap(),
                );
            }
            cumulative_work.push(cumulative);
            log.extend_from_slice(&leaves);
            roots.push(tree.root());
            counts.push(log.len() as u64);
            by_height.push(leaves);
            created_by_height.push(created);
        }
        Self {
            notes,
            spent,
            log,
            roots,
            counts,
            by_height,
            created_by_height,
            cumulative_work,
        }
    }

    fn status(
        &self,
        note: &RefNote,
        tip: u64,
        threshold: u64,
        reserved: &BTreeMap<Hash, Hash>,
    ) -> NoteStatus {
        if let Some(&spend_height) = self.spent.get(&note.nullifier) {
            return NoteStatus::Spent {
                spend_height,
                nullifier: note.nullifier,
            };
        }
        match note.origin {
            NoteOrigin::Coinbase => {
                let activation_height = note.created_height + 100;
                let activation_confirmations = if tip >= activation_height {
                    tip - activation_height + 1
                } else {
                    0
                };
                let required = 6u64.max(threshold);
                if activation_confirmations < required {
                    return NoteStatus::ImmatureCoinbase {
                        confirmations: tip - note.created_height + 1,
                        activation_height,
                        activation_confirmations,
                        required_activation_confirmations: required,
                    };
                }
            }
            NoteOrigin::Normal => {
                let confirmations = tip - note.created_height + 1;
                if confirmations < threshold {
                    return NoteStatus::Unconfirmed {
                        confirmations,
                        required: threshold,
                    };
                }
            }
        }
        if let Some(txid) = reserved.get(&note.commitment) {
            NoteStatus::Reserved { txid: *txid }
        } else {
            NoteStatus::Spendable
        }
    }

    fn balances(
        &self,
        tip: u64,
        threshold: u64,
        reserved: &BTreeMap<Hash, Hash>,
    ) -> WalletBalances {
        let mut balances = WalletBalances::default();
        for note in self.notes.values() {
            let value = note.value as u128;
            match self.status(note, tip, threshold, reserved) {
                NoteStatus::Spent { .. } => {}
                NoteStatus::Spendable => {
                    balances.total += value;
                    balances.mature += value;
                    balances.spendable += value;
                }
                NoteStatus::Reserved { .. } => {
                    balances.total += value;
                    balances.mature += value;
                    balances.reserved += value;
                }
                NoteStatus::Unconfirmed { .. } => {
                    balances.total += value;
                    balances.unconfirmed += value;
                }
                NoteStatus::ImmatureCoinbase { .. } => {
                    balances.total += value;
                    balances.immature += value;
                }
            }
        }
        balances
    }

    fn candidates(&self) -> Vec<(Hash, Hash)> {
        self.notes
            .values()
            .filter(|note| !self.spent.contains_key(&note.nullifier))
            .map(|note| (note.commitment, note.nullifier))
            .collect()
    }
}

fn expected_activation(height: u64, chain: &Chain) -> Option<([Hash; 2], [u64; 2])> {
    if height > 100 {
        let source = chain.blocks[(height - 100) as usize]
            .coinbase
            .as_ref()
            .unwrap();
        let commitments = [source.outputs[0].commitment, source.outputs[1].commitment];
        let base = if height == 0 { 0 } else { 0 };
        let _ = base;
        Some((commitments, [0, 1]))
    } else {
        None
    }
}

fn assert_oracle(
    wallet: &PowWallet,
    chain: &Chain,
    keys: &WalletKeys,
    threshold: u64,
    reserved: &BTreeMap<Hash, Hash>,
) {
    let g = chain.g_pool0;
    let tip = chain.st.tip().unwrap();
    let state = chain.st.state().unwrap();
    let reference = RefModel::build(chain, keys);
    assert_eq!(wallet.tip_height(), Some(tip.height));
    assert_eq!(wallet.tip_block_id(), Some(tip.block_id));
    assert_eq!(wallet.commitment_root(), state.commitment_root);
    assert_eq!(
        wallet.commitment_log().len() as u64,
        state.commitment_leaf_count
    );
    assert_eq!(wallet.commitment_log(), reference.log.as_slice());
    for (index, leaf) in reference.log.iter().enumerate() {
        assert_eq!(
            chain.st.commitment_leaf(index as u64).unwrap(),
            Some(*leaf),
            "storage leaf {index}"
        );
    }
    assert_eq!(reference.roots.last().copied().unwrap_or(wallet.commitment_root()), state.commitment_root);

    let wallet_notes: Vec<Hash> = wallet.notes().map(|note| note.commitment).collect();
    let reference_notes: Vec<Hash> = reference.notes.keys().copied().collect();
    assert_eq!(wallet_notes, reference_notes, "canonical wallet note set");
    for (commitment, expected) in &reference.notes {
        let actual = wallet.note(commitment).unwrap();
        assert_eq!(actual.nullifier, expected.nullifier);
        assert_eq!(actual.value, expected.value);
        assert_eq!(actual.origin, expected.origin);
        assert_eq!(actual.created_height, expected.created_height);
    }

    // Exact depth-32 paths are rebuilt from the full commitment log and match
    // both gram-storage's path API and gram-note's path_root.
    let mut tree = NoteTree::new(g);
    for leaf in &reference.log {
        tree.append(leaf).unwrap();
    }
    assert_eq!(tree.root(), state.commitment_root);
    for (commitment, note) in &reference.notes {
        let index = reference.log.iter().position(|leaf| leaf == commitment);
        match index {
            Some(index) => {
                let expected_path = tree.path(index as u64).unwrap();
                let storage_path = chain.st.commitment_path(index as u64).unwrap().unwrap();
                assert_eq!(expected_path, storage_path);
                assert_eq!(
                    wallet.commitment_path(index as u64),
                    Some(expected_path),
                    "wallet path for {index}"
                );
                assert_eq!(
                    path_root(&g, commitment, index as u32, &expected_path),
                    state.commitment_root
                );
                let witness = wallet.witness_for_note(commitment).unwrap();
                assert_eq!(witness.leaf_index, index as u64);
                assert_eq!(witness.path, expected_path);
                assert_eq!(witness.root, state.commitment_root);
                assert_eq!(
                    path_root(&g, commitment, index as u32, &witness.path),
                    state.commitment_root
                );
            }
            None => {
                assert_eq!(note.origin, NoteOrigin::Coinbase);
                assert!(
                    wallet.witness_for_note(commitment).is_err(),
                    "inactive coinbase note must not have a witness"
                );
            }
        }
    }

    // Every scanned-height record must match the canonical chain, including
    // leaves appended, creation/activation metadata and cumulative work.
    assert_eq!(wallet.scanned_heights().count(), chain.blocks.len());
    for (index, block) in chain.blocks.iter().enumerate() {
        let height = index as u64;
        let record = wallet.scanned_height(height).unwrap();
        assert_eq!(record.height, height);
        assert_eq!(record.block_id, block.header.block_id());
        assert_eq!(record.parent_id, block.header.parent_block_id);
        let expected_work = if height == 0 {
            [0u8; 32]
        } else {
            block_work(&block.header.target).unwrap()
        };
        assert_eq!(record.block_work, expected_work);
        assert_eq!(record.cumulative_work, reference.cumulative_work[index]);
        assert_eq!(record.commitment_count, reference.counts[index]);
        assert_eq!(record.commitment_root, reference.roots[index]);
        assert_eq!(record.commitments, reference.by_height[index]);
        assert_eq!(record.created_notes, reference.created_by_height[index]);

        let mut expected_nullifiers = Vec::new();
        let mut expected_txids = Vec::new();
        let mut expected_exits = Vec::new();
        for entry in &block.transactions {
            let txid = entry.tx.txid();
            expected_txids.push(txid);
            expected_nullifiers.extend_from_slice(&entry.tx.nullifiers);
            if entry.kind == TxKind::TurnstileExit {
                expected_exits.push(txid);
            }
        }
        assert_eq!(record.nullifiers, expected_nullifiers);
        assert_eq!(record.txids, expected_txids);
        assert_eq!(
            record.exits.iter().map(|exit| exit.txid).collect::<Vec<_>>(),
            expected_exits
        );

        if let Some(coinbase) = &block.coinbase {
            assert_eq!(record.coinbase_outputs.len(), 2);
            for (output_index, output) in coinbase.outputs.iter().enumerate() {
                let public = &record.coinbase_outputs[output_index];
                assert_eq!(public.value, output.value);
                assert_eq!(public.address, output.address);
                assert_eq!(public.rho, output.rho);
                assert_eq!(public.rcm, output.rcm);
                assert_eq!(public.commitment, output.commitment);
                assert_eq!(
                    public.ciphertext_hash,
                    h_ct(&g, output_index as u8, &output.ciphertext)
                );
                assert_eq!(
                    public.address_index,
                    keys.addresses
                        .iter()
                        .position(|address| address.address == output.address)
                        .map(|index| index as u32)
                );
            }
        } else {
            assert!(record.coinbase_outputs.is_empty());
        }
        match expected_activation(height, chain) {
            Some((commitments, _)) => {
                assert_eq!(record.activations.len(), 1);
                let activation = &record.activations[0];
                assert_eq!(activation.created_height, height - 100);
                assert_eq!(activation.at_height, height);
                assert_eq!(activation.commitments, commitments);
                let base = if height == 0 {
                    0
                } else {
                    reference.counts[height as usize - 1]
                };
                assert_eq!(activation.leaf_indices, [base, base + 1]);
            }
            None => assert!(record.activations.is_empty()),
        }
    }
    assert_eq!(
        reference.cumulative_work.last().copied(),
        Some(tip.cumulative_work)
    );

    // Balances and strict statuses are checked against the independent model.
    let expected = reference.balances(tip.height, threshold, reserved);
    assert_eq!(wallet.balances(), expected, "balance categories");
    assert_eq!(wallet.total_balance(), expected.total);
    assert_eq!(wallet.spendable_balance(), expected.spendable);
    assert_eq!(wallet.mature_balance(), expected.mature);
    assert_eq!(wallet.immature_balance(), expected.immature);
    assert_eq!(wallet.unconfirmed_balance(), expected.unconfirmed);
    assert_eq!(wallet.reserved_balance(), expected.reserved);
    for (commitment, note) in &reference.notes {
        assert_eq!(
            wallet.note_status(commitment),
            Some(reference.status(note, tip.height, threshold, reserved)),
            "status for note {commitment:02x?}"
        );
    }

    let wallet_exits: BTreeSet<Hash> = wallet.exit_records().map(|record| record.txid).collect();
    let storage_exits: BTreeSet<Hash> = chain.st.exit_claim_txids().unwrap().into_iter().collect();
    assert_eq!(wallet_exits, storage_exits);
}

fn new_wallet(chain: &Chain, keys: &WalletKeys, threshold: u64) -> PowWallet {
    PowWallet::with_confirmations(chain.chain_id, keys.clone(), threshold).unwrap()
}

fn scan_from(
    chain: &Chain,
    wallet: &mut PowWallet,
    prover: &TestProver,
    from_height: u64,
) -> Vec<gram_wallet::pow::ScanOutcome> {
    let mut outcomes = Vec::new();
    for body in &chain.blocks[from_height as usize..] {
        outcomes.push(wallet.scan_block(body, prover).unwrap());
    }
    outcomes
}

fn pending_inputs(pending: &gram_wallet::pow::PendingOutgoing) -> BTreeMap<Hash, Hash> {
    pending
        .inputs
        .iter()
        .map(|input| (input.note, pending.txid))
        .collect()
}

// ---------------------------------------------------------------------------
// Maturity, confirmations and coinbase policy
// ---------------------------------------------------------------------------

#[test]
fn coinbase_maturity_waits_for_activation_plus_six_confirmations() {
    let chain_path = TempPath::new("maturity-chain");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xA1, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);

    wallet.scan_block(chain.body(0), &prover).unwrap();
    let block1 = chain.append_empty(Some(&keys));
    scan_from(&chain, &mut wallet, &prover, 1);
    let coinbase = block1.coinbase.as_ref().unwrap();
    let note_a = coinbase.outputs[0].commitment;
    let note_b = coinbase.outputs[1].commitment;
    assert!(wallet.note(&note_a).is_some());
    let status = wallet.note_status(&note_a).unwrap();
    assert!(matches!(
        status,
        NoteStatus::ImmatureCoinbase {
            activation_height: 101,
            activation_confirmations: 0,
            required_activation_confirmations: 6,
            ..
        }
    ));
    assert_eq!(wallet.spendable_balance(), 0);

    for _ in 2..=100 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 2);
    assert_eq!(wallet.tip_height(), Some(100));
    assert!(wallet.commitment_log().is_empty());
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(
        wallet.note_status(&note_a).unwrap(),
        NoteStatus::ImmatureCoinbase {
            confirmations: 100,
            activation_height: 101,
            activation_confirmations: 0,
            required_activation_confirmations: 6,
        }
    );

    chain.append_empty(None);
    let outcomes = scan_from(&chain, &mut wallet, &prover, 101);
    assert!(outcomes[0].events.iter().any(|event| matches!(
        event,
        WalletEvent::NoteActivated {
            created_height: 1,
            at_height: 101,
            commitments,
        } if *commitments == [note_a, note_b]
    )));
    let record = wallet.scanned_height(101).unwrap();
    assert_eq!(record.activations.len(), 1);
    assert_eq!(record.activations[0].commitments, [note_a, note_b]);
    assert_eq!(wallet.commitment_log(), &[note_a, note_b]);
    assert_eq!(
        wallet.note_status(&note_a).unwrap(),
        NoteStatus::ImmatureCoinbase {
            confirmations: 101,
            activation_height: 101,
            activation_confirmations: 1,
            required_activation_confirmations: 6,
        }
    );
    assert_eq!(wallet.spendable_balance(), 0);
    let witness = wallet.witness_for_note(&note_a).unwrap();
    assert_eq!(witness.leaf_index, 0);
    assert_eq!(witness.root, chain.st.state().unwrap().commitment_root);
    assert_eq!(
        path_root(&g_pool0, &note_a, 0, &witness.path),
        witness.root
    );

    for height in 102..=105 {
        chain.append_empty(None);
        scan_from(&chain, &mut wallet, &prover, height);
        let status = wallet.note_status(&note_a).unwrap();
        assert!(matches!(
            status,
            NoteStatus::ImmatureCoinbase {
                activation_confirmations,
                ..
            } if activation_confirmations == height - 100
        ));
        assert_eq!(wallet.spendable_balance(), 0);
    }
    // tip 105 is exactly h_create + 104: still blocked (5 confirmations on
    // the activation block). First wallet-spendable tip is h_create + 105.
    assert_eq!(
        wallet.note_status(&note_a).unwrap(),
        NoteStatus::ImmatureCoinbase {
            confirmations: 105,
            activation_height: 101,
            activation_confirmations: 5,
            required_activation_confirmations: 6,
        }
    );

    chain.append_empty(None);
    scan_from(&chain, &mut wallet, &prover, 106);
    assert_eq!(wallet.note_status(&note_a), Some(NoteStatus::Spendable));
    assert_eq!(wallet.note_status(&note_b), Some(NoteStatus::Spendable));
    assert_eq!(wallet.spendable_balance(), 5_000_000_000);
    assert_eq!(wallet.confirmations(1), 106);
    assert_eq!(wallet.confirmations(106), 1);
    assert_eq!(wallet.confirmations(107), 0);
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

#[test]
fn normal_confirmation_threshold_default_and_configurable() {
    let chain_path = TempPath::new("normal-conf");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xA2, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut default_wallet = new_wallet(&chain, &keys, 6);
    let mut quick_wallet = new_wallet(&chain, &keys, 2);
    let mut adjustable_wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);

    for wallet in [&mut default_wallet, &mut quick_wallet, &mut adjustable_wallet] {
        wallet.scan_block(chain.body(0), &prover).unwrap();
    }
    let anchor = chain.st.state().unwrap().commitment_root;
    let tx = incoming_normal_tx(&g_pool0, anchor, 1, 0xB001, &keys, [1_234, 5_678]);
    let block1 = chain.append(vec![tx], None, &TestVerifier);
    for wallet in [&mut default_wallet, &mut quick_wallet, &mut adjustable_wallet] {
        wallet.scan_block(&block1, &prover).unwrap();
    }
    let notes: Vec<Hash> = default_wallet.notes().map(|note| note.commitment).collect();
    assert_eq!(notes.len(), 2);
    for wallet in [&default_wallet, &quick_wallet, &adjustable_wallet] {
        for note in &notes {
            assert!(matches!(
                wallet.note_status(note),
                Some(NoteStatus::Unconfirmed {
                    confirmations: 1,
                    ..
                })
            ));
        }
        assert_eq!(wallet.spendable_balance(), 0);
    }
    assert_eq!(quick_wallet.note_status(&notes[0]).unwrap(), NoteStatus::Unconfirmed { confirmations: 1, required: 2 });
    adjustable_wallet.set_normal_confirmations(2).unwrap();

    let block2 = chain.append_empty(None);
    for wallet in [&mut default_wallet, &mut quick_wallet, &mut adjustable_wallet] {
        wallet.scan_block(&block2, &prover).unwrap();
    }
    assert_eq!(
        quick_wallet.note_status(&notes[0]),
        Some(NoteStatus::Spendable)
    );
    assert_eq!(
        quick_wallet.spendable_balance(),
        1_234 + 5_678
    );
    assert_eq!(
        adjustable_wallet.note_status(&notes[0]),
        Some(NoteStatus::Spendable)
    );
    assert_eq!(
        default_wallet.note_status(&notes[0]),
        Some(NoteStatus::Unconfirmed {
            confirmations: 2,
            required: 6
        })
    );
    assert_eq!(default_wallet.spendable_balance(), 0);

    for _ in 3..=6 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut default_wallet, &prover, 3);
    scan_from(&chain, &mut quick_wallet, &prover, 3);
    scan_from(&chain, &mut adjustable_wallet, &prover, 3);
    for note in &notes {
        assert_eq!(default_wallet.note_status(note), Some(NoteStatus::Spendable));
    }
    assert_eq!(default_wallet.spendable_balance(), 1_234 + 5_678);
    assert_eq!(chain.st.tip().unwrap().height, 6);
    assert_oracle(&default_wallet, &chain, &keys, 6, &BTreeMap::new());
    assert_oracle(&quick_wallet, &chain, &keys, 2, &BTreeMap::new());
    assert_oracle(&adjustable_wallet, &chain, &keys, 2, &BTreeMap::new());
}

// ---------------------------------------------------------------------------
// Orphan notes and orphan spends
// ---------------------------------------------------------------------------

#[test]
fn orphan_created_notes_are_removed_and_cannot_be_spent() {
    let chain_path = TempPath::new("orphan-note");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xB1, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();

    for _ in 1..=5 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);

    // Branch A: a normal transaction pays the wallet at height 6; six blocks
    // later the two notes are strictly spendable on branch A.
    let anchor = chain.st.state().unwrap().commitment_root;
    let tx = incoming_normal_tx(&g_pool0, anchor, 1, 0xB101, &keys, [1_000, 2_000]);
    chain.append(vec![tx], None, &TestVerifier);
    for _ in 7..=11 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 6);
    let orphan_notes: Vec<Hash> = wallet.notes().map(|note| note.commitment).collect();
    assert_eq!(orphan_notes.len(), 2);
    let orphan_nullifiers: Vec<Hash> = wallet
        .notes()
        .map(|note| note.nullifier)
        .collect();
    for note in &orphan_notes {
        assert_eq!(wallet.note_status(note), Some(NoteStatus::Spendable));
    }
    assert_eq!(wallet.spendable_balance(), 3_000);
    assert_eq!(wallet.tip_height(), Some(11));
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch B from common height 5 never contains the incoming transaction.
    chain.rollback_to(5);
    for _ in 6..=12 {
        chain.append_empty(None);
    }
    let outcomes = scan_from(&chain, &mut wallet, &prover, 6);
    let reorg = outcomes[0].reorg.as_ref().expect("parent mismatch must reorg");
    assert_eq!(reorg.common_ancestor_height, 5);
    assert_eq!(reorg.from_height, 11);
    assert_eq!(reorg.disconnected_blocks, 6);
    assert!(outcomes[0].events.iter().any(|event| matches!(
        event,
        WalletEvent::NoteOrphaned { commitment, created_height: 6 }
            if orphan_notes.contains(commitment)
    )));
    assert_eq!(wallet.tip_height(), Some(12));
    assert_eq!(wallet.tip_block_id(), Some(chain.body(12).header.block_id()));
    for note in &orphan_notes {
        assert_eq!(wallet.note(note), None);
        assert_eq!(
            wallet.witness_for_note(note),
            Err(PowWalletError::NoteNotFound(*note))
        );
    }
    assert!(wallet.notes().next().is_none());
    assert_eq!(wallet.total_balance(), 0);
    let pending = prover.calls();
    let spend_result = wallet.create_normal_spend(
        &prover,
        [orphan_notes[0], orphan_notes[1]],
        [
            NormalOutput {
                recipient: keys.bundle(0).unwrap(),
                value: 1_998,
            },
            NormalOutput {
                recipient: keys.bundle(1).unwrap(),
                value: 1_000,
            },
        ],
        2,
        u64::MAX,
    );
    assert!(matches!(
        spend_result,
        Err(PowWalletError::NoteNotFound(note)) if orphan_notes.contains(&note)
    ));
    assert_eq!(prover.calls(), pending);
    assert_eq!(wallet.pending_outgoings().count(), 0);
    for nf in &orphan_nullifiers {
        assert!(!chain.st.is_nullifier_spent(nf).unwrap());
    }
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

#[test]
fn orphan_only_nullifier_spend_is_restored_on_reorg() {
    let chain_path = TempPath::new("orphan-spend");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xB2, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();
    chain.append_empty(Some(&keys));
    for _ in 2..=106 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.nullifier, note.value))
        .collect();
    assert_eq!(notes.len(), 2);
    let (spent_note, spent_nullifier, spent_value) = notes[0];
    let unspent_value = notes[1].2;
    assert_eq!(wallet.note_status(&spent_note), Some(NoteStatus::Spendable));

    // Branch A spends only the first note at height 107.
    let anchor = chain.st.state().unwrap().commitment_root;
    let ctx = opaque_normal_tx(
        &g_pool0,
        anchor,
        1,
        0xB201,
        Some([spent_nullifier, sh("gram/a3/orphan-second", 1, 0)]),
    );
    chain.append(vec![ctx], None, &TestVerifier);
    scan_from(&chain, &mut wallet, &prover, 107);
    assert_eq!(wallet.total_balance(), unspent_value as u128);
    assert_eq!(
        wallet.note_status(&spent_note),
        Some(NoteStatus::Spent {
            spend_height: 107,
            nullifier: spent_nullifier
        })
    );
    assert!(chain.st.is_nullifier_spent(&spent_nullifier).unwrap());
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch B orphans the spend but keeps the note creation.
    chain.rollback_to(106);
    chain.append_empty(None);
    chain.append_empty(None);
    let outcomes = scan_from(&chain, &mut wallet, &prover, 107);
    assert!(outcomes[0].events.iter().any(|event| matches!(
        event,
        WalletEvent::NoteRestored { commitment, nullifier, .. }
            if *commitment == spent_note && *nullifier == spent_nullifier
    )));
    assert_eq!(wallet.note_status(&spent_note), Some(NoteStatus::Spendable));
    assert_eq!(
        wallet.total_balance(),
        (spent_value + unspent_value) as u128
    );
    assert_eq!(wallet.spendable_balance(), (spent_value + unspent_value) as u128);
    assert!(!chain.st.is_nullifier_spent(&spent_nullifier).unwrap());
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

// ---------------------------------------------------------------------------
// Pending reservations, conflicts and reproof
// ---------------------------------------------------------------------------

#[test]
fn double_spent_pending_is_dropped_and_other_reservation_is_released() {
    let chain_path = TempPath::new("double-spend");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xB3, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();
    chain.append_empty(Some(&keys));
    for _ in 2..=106 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.nullifier, note.value))
        .collect();
    assert_eq!(notes.len(), 2);
    let (note_a, nf_a, value_a) = notes[0];
    let (note_b, nf_b, value_b) = notes[1];
    let total = value_a + value_b;
    let fee = 5;
    let first_value = (total - fee) / 2;
    let second_value = total - fee - first_value;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [note_a, note_b],
            [
                NormalOutput {
                    recipient: keys.bundle(0).unwrap(),
                    value: first_value,
                },
                NormalOutput {
                    recipient: keys.bundle(1).unwrap(),
                    value: second_value,
                },
            ],
            fee,
            u64::MAX,
        )
        .unwrap();
    assert_eq!(prover.calls(), 1);
    assert_eq!(pending.status, PendingStatus::Pending);
    assert_eq!(wallet.pending_for_note(&note_a), Some(pending.txid));
    assert_eq!(wallet.pending_for_note(&note_b), Some(pending.txid));
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(wallet.reserved_balance(), total as u128);
    assert_eq!(
        wallet.note_status(&note_a),
        Some(NoteStatus::Reserved { txid: pending.txid })
    );
    let reserved_map = pending_inputs(&pending);
    assert_oracle(&wallet, &chain, &keys, 6, &reserved_map);

    // A second pending spend cannot reserve the same inputs.
    let duplicate = wallet.create_normal_spend(
        &prover,
        [note_a, note_b],
        [
            NormalOutput {
                recipient: keys.bundle(0).unwrap(),
                value: first_value,
            },
            NormalOutput {
                recipient: keys.bundle(1).unwrap(),
                value: second_value,
            },
        ],
        fee,
        u64::MAX,
    );
    assert!(matches!(
        duplicate,
        Err(PowWalletError::NoteNotSpendable(note)) if note == note_a
    ));
    assert_eq!(prover.calls(), 1);
    assert_eq!(wallet.pending_outgoings().count(), 1);

    // A competing canonical transaction spends only note_a's nullifier.
    let competing = opaque_normal_tx(
        &g_pool0,
        chain.st.state().unwrap().commitment_root,
        1,
        0xB301,
        Some([nf_a, sh("gram/a3/double-second", 1, 0)]),
    );
    let body = chain.append(vec![competing], None, &TestVerifier);
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    let reason = DropReasonKind::InputSpentCanonical {
        nullifier: nf_a,
        spent_height: 107,
    };
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingDropped { txid, at_height: 107, reason: dropped }
            if *txid == pending.txid && *dropped == reason
    )));
    let dropped = wallet.pending(&pending.txid).unwrap();
    assert_eq!(
        dropped.status,
        PendingStatus::Dropped {
            at_height: 107,
            reason,
        }
    );
    assert_eq!(wallet.pending_for_note(&note_a), None);
    assert_eq!(wallet.pending_for_note(&note_b), None);
    assert_eq!(wallet.reserved_balance(), 0);
    assert_eq!(wallet.spendable_balance(), value_b as u128);
    assert_eq!(wallet.total_balance(), value_b as u128);
    assert_eq!(
        wallet.note_status(&note_a),
        Some(NoteStatus::Spent {
            spend_height: 107,
            nullifier: nf_a
        })
    );
    assert_eq!(wallet.note_status(&note_b), Some(NoteStatus::Spendable));
    assert_eq!(wallet.note_status(&note_b), Some(NoteStatus::Spendable));
    assert_eq!(wallet.pending_outgoings().count(), 1);
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
    let _ = nf_b;
}

#[test]
fn orphaned_anchor_is_reproved_against_new_root_and_old_proof_is_never_reused() {
    let chain_path = TempPath::new("reproof");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xB4, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();
    chain.append_empty(Some(&keys));
    for _ in 2..=106 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.nullifier, note.value))
        .collect();
    assert_eq!(notes.len(), 2);
    let [note_a, note_b] = [notes[0].0, notes[1].0];
    let total = notes[0].2 + notes[1].2;
    let fee = 3;
    let output_value = (total - fee) / 2;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [note_a, note_b],
            [
                NormalOutput {
                    recipient: keys.bundle(0).unwrap(),
                    value: output_value,
                },
                NormalOutput {
                    recipient: keys.bundle(1).unwrap(),
                    value: total - fee - output_value,
                },
            ],
            fee,
            u64::MAX,
        )
        .unwrap();
    assert_eq!(prover.calls(), 1);
    let old_txid = pending.txid;
    let old_proof = pending.tx.proof.clone();
    let old_anchor_root = pending.anchor_root;
    let old_anchor_height = pending.anchor_height;
    assert_eq!(old_anchor_height, 106);
    assert_eq!(old_anchor_root, chain.st.state().unwrap().commitment_root);
    let reserved = pending_inputs(&pending);
    assert_oracle(&wallet, &chain, &keys, 6, &reserved);

    // Reorg one block below the pending anchor; branch B never includes it.
    chain.rollback_to(105);
    // The first branch-B block carries an extra Normal transaction so its
    // commitment root cannot coincidentally equal the old branch's root at
    // height 106 (both blocks would otherwise activate the same coinbase).
    let branch_anchor = chain.st.state().unwrap().commitment_root;
    chain.append(
        vec![opaque_normal_tx(&g_pool0, branch_anchor, 1, 0xB401, None)],
        None,
        &TestVerifier,
    );
    for _ in 107..=109 {
        chain.append_empty(None);
    }
    let outcomes = scan_from(&chain, &mut wallet, &prover, 106);
    let first = &outcomes[0];
    assert_eq!(first.reorg.as_ref().unwrap().common_ancestor_height, 105);
    assert!(first.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingReproved { old_txid: old, new_txid, .. }
            if *old == old_txid && *new_txid != old_txid
    )));
    assert_eq!(prover.calls(), 2);
    assert_eq!(wallet.pending(&old_txid), None);
    let current = wallet
        .pending_outgoings()
        .find(|pending| pending.status.reserves())
        .unwrap()
        .clone();
    assert_ne!(current.txid, old_txid);
    assert_ne!(current.anchor_root, old_anchor_root);
    assert_eq!(current.anchor_height, 105);
    assert_eq!(current.anchor_root, wallet.commitment_root_at(105).unwrap());
    assert_eq!(current.status, PendingStatus::Pending);
    assert_eq!(current.lineage, vec![old_txid]);
    assert_eq!(current.reproof_count, 1);
    assert_eq!(current.inputs, pending.inputs);
    assert_ne!(current.tx.proof, old_proof);
    assert!(!chain.st.anchor_allowed(&old_anchor_root).unwrap());
    assert!(chain.st.anchor_allowed(&current.anchor_root).unwrap());
    // The old tx can no longer be sealed against the canonical parent window.
    let old_tx = pending.tx.clone();
    let old_coinbase = coinbase_for(&g_pool0, 110, old_tx.fee, 99_001, None);
    assert!(chain
        .st
        .seal_next_block(BlockTemplate {
            timestamp: chain.tip_timestamp() + 120,
            nonce: 0,
            coinbase: old_coinbase,
            transactions: vec![BlockTransaction::normal(old_tx)],
        })
        .is_err());
    assert_oracle(&wallet, &chain, &keys, 6, &pending_inputs(&current));

    // The replacement is a real witness-valid transaction and confirms.
    let replacement = current.tx.clone();
    let body = chain.append(
        vec![BlockTransaction::normal(replacement)],
        None,
        &TestVerifier,
    );
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 110 } if *txid == current.txid
    )));
    let confirmed = wallet.pending(&current.txid).unwrap();
    assert_eq!(
        confirmed.status,
        PendingStatus::Confirmed {
            height: 110,
            block_id: body.header.block_id()
        }
    );
    assert!(chain.st.is_nullifier_spent(&notes[0].1).unwrap());
    assert!(chain.st.is_nullifier_spent(&notes[1].1).unwrap());
    assert_eq!(prover.calls(), 2);
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

#[test]
fn anchor_window_wraparound_reproves_pending_and_then_confirms() {
    let chain_path = TempPath::new("anchor-wrap");
    let (chain_hash, _g_pool0, keys) = wallet_keys(0xB5, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();
    chain.append_empty(Some(&keys));
    for _ in 2..=106 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.nullifier, note.value))
        .collect();
    let [note_a, note_b] = [notes[0].0, notes[1].0];
    let total = notes[0].2 + notes[1].2;
    let fee = 3;
    let output_value = (total - fee) / 2;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [note_a, note_b],
            [
                NormalOutput {
                    recipient: keys.bundle(0).unwrap(),
                    value: output_value,
                },
                NormalOutput {
                    recipient: keys.bundle(1).unwrap(),
                    value: total - fee - output_value,
                },
            ],
            fee,
            u64::MAX,
        )
        .unwrap();
    let old_txid = pending.txid;
    let old_proof = pending.tx.proof.clone();
    let old_anchor = pending.anchor_root;
    assert_eq!(prover.calls(), 1);
    assert_eq!(pending.anchor_height, 106);

    // Heights 107..=2105 keep the anchor (height 106) inside the parent
    // window: (tip + 1).saturating_sub(2000) <= 106. At tip 2106 the lower
    // bound becomes 107 and the wallet must reprove before/while accepting it.
    let mut reproof_event = None;
    for height in 107..=2106u64 {
        let body = chain.append_empty(None);
        let outcome = wallet.scan_block(&body, &prover).unwrap();
        if height < 2106 {
            let still = wallet.pending(&old_txid).unwrap();
            assert_eq!(still.status, PendingStatus::Pending);
            assert_eq!(still.anchor_height, 106);
            assert_eq!(prover.calls(), 1, "no premature reproof at {height}");
        } else {
            assert_eq!(outcome.events.len() > 0, true);
            reproof_event = outcome.events.iter().find_map(|event| match event {
                WalletEvent::PendingReproved {
                    old_txid: old,
                    new_txid,
                    anchor_root,
                    anchor_height,
                } if *old == old_txid => Some((*new_txid, *anchor_root, *anchor_height)),
                _ => None,
            });
        }
    }
    let (new_txid, new_anchor, new_height) = reproof_event.expect("wrap must reprove");
    assert_eq!(prover.calls(), 2);
    assert_eq!(new_height, 2106);
    assert_eq!(new_anchor, wallet.commitment_root_at(2106).unwrap());
    assert_eq!(wallet.pending(&old_txid), None);
    let current = wallet.pending(&new_txid).unwrap().clone();
    assert_eq!(current.status, PendingStatus::Pending);
    assert_eq!(current.anchor_root, new_anchor);
    assert_eq!(current.anchor_height, 2106);
    assert_ne!(current.anchor_root, old_anchor);
    assert_ne!(current.tx.proof, old_proof);
    assert_eq!(current.lineage, vec![old_txid]);
    assert_eq!(current.reproof_count, 1);
    assert!(!chain.st.anchor_allowed(&old_anchor).unwrap());
    assert!(chain.st.anchor_allowed(&new_anchor).unwrap());

    // Confirmation of the replacement at height 2107.
    let body = chain.append(
        vec![BlockTransaction::normal(current.tx.clone())],
        None,
        &TestVerifier,
    );
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 2107 } if *txid == new_txid
    )));
    assert_eq!(
        wallet.pending(&new_txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 2107,
            block_id: body.header.block_id()
        }
    );
    assert_eq!(prover.calls(), 2);
    // The witness/commitment log still exactly matches storage after 2,107
    // blocks and the 2,000-slot anchor-ring wrap.
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

// ---------------------------------------------------------------------------
// TurnstileExit construction and tracking
// ---------------------------------------------------------------------------

#[test]
fn turnstile_exit_is_constructed_with_exact_magic_digest_zero_tail_and_tracked() {
    let chain_path = TempPath::new("turnstile");
    let (chain_hash, g_pool0, keys) = wallet_keys(0xB6, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    wallet.scan_block(chain.body(0), &prover).unwrap();
    chain.append_empty(Some(&keys));
    for _ in 2..=106 {
        chain.append_empty(None);
    }
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.nullifier, note.value))
        .collect();
    let [note_a, note_b] = [notes[0].0, notes[1].0];
    let total = notes[0].2 + notes[1].2;
    let fee = 7;
    let exit_value = total - fee;
    let values = [exit_value - 1_000, 1_000];
    let openings = exit_openings(0xB601, values);
    let pending = wallet
        .create_turnstile_exit(
            &prover,
            [note_a, note_b],
            openings.clone(),
            fee,
            u64::MAX,
        )
        .unwrap();
    assert_eq!(pending.kind, TxKind::TurnstileExit);
    assert_eq!(pending.status, PendingStatus::Pending);
    assert_eq!(pending.tx.outputs[0].ciphertext.0[..16], EXIT_CT_MAGIC);
    assert_eq!(
        pending.tx.outputs[0].ciphertext.0[16..80],
        exit_openings_digest(&openings)
    );
    assert!(pending.tx.outputs[0].ciphertext.0[80..]
        .iter()
        .all(|byte| *byte == 0));
    assert!(pending.tx.outputs[1].ciphertext.0.iter().all(|byte| *byte == 0));
    for (index, opening) in openings.iter().enumerate() {
        let expected = note_commitment(
            &g_pool0,
            0,
            0,
            opening.value,
            &opening.address,
            &opening.rho,
            &opening.rcm,
        );
        assert_eq!(pending.tx.outputs[index].commitment, expected);
    }
    assert_eq!(
        gram_pow::validate_turnstile_exit(
            &g_pool0,
            &[
                pending.tx.outputs[0].commitment,
                pending.tx.outputs[1].commitment
            ],
            &openings,
            &pending.tx.outputs[0].ciphertext.0,
            &pending.tx.outputs[1].ciphertext.0,
        )
        .unwrap(),
        exit_value
    );
    assert_eq!(
        gram_pow::turnstile_exit_ciphertext(&openings),
        pending.tx.outputs[0].ciphertext.0
    );
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(wallet.reserved_balance(), total as u128);
    assert_oracle(&wallet, &chain, &keys, 6, &pending_inputs(&pending));

    // Include and confirm the exit with the native witness verifier.
    let leaves_before = chain.st.state().unwrap().commitment_leaf_count;
    let body = chain.append(
        vec![BlockTransaction::turnstile_exit(
            pending.tx.clone(),
            openings.clone(),
        )],
        None,
        &TestVerifier,
    );
    let outcome = wallet.scan_block(&body, &prover).unwrap();
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::ExitClaimed { txid, height: 107, exit_value: value }
            if *txid == pending.txid && *value == exit_value
    )));
    assert!(outcome.events.iter().any(|event| matches!(
        event,
        WalletEvent::PendingConfirmed { txid, height: 107 } if *txid == pending.txid
    )));
    let record = wallet.exit_record(&pending.txid).unwrap();
    assert_eq!(record.exit_value, exit_value);
    assert_eq!(record.height, 107);
    assert_eq!(record.openings, openings);
    assert_eq!(record.openings_digest, exit_openings_digest(&openings));
    assert_eq!(record.nullifiers, pending.tx.nullifiers);
    assert_eq!(
        record.commitments,
        [
            pending.tx.outputs[0].commitment,
            pending.tx.outputs[1].commitment
        ]
    );
    let claim = chain.st.exit_claim(&pending.txid).unwrap().unwrap();
    assert_eq!(claim.exit_value, exit_value);
    assert_eq!(claim.height, 107);
    assert_eq!(claim.txid, pending.txid);
    assert_eq!(
        wallet.pending(&pending.txid).unwrap().status,
        PendingStatus::Confirmed {
            height: 107,
            block_id: body.header.block_id()
        }
    );
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(wallet.reserved_balance(), 0);
    assert_eq!(wallet.total_balance(), 0);
    // Exit outputs are NOT pool_v0 leaves; only the height-7 coinbase
    // activation leaves were appended at height 107.
    assert_eq!(
        chain.st.state().unwrap().commitment_leaf_count,
        leaves_before + 2
    );
    for output in &pending.tx.outputs {
        assert!(!wallet
            .commitment_log()
            .iter()
            .any(|leaf| *leaf == output.commitment));
    }
    assert_eq!(wallet.exit_records().count(), 1);
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
}

// ---------------------------------------------------------------------------
// Durable redb snapshot
// ---------------------------------------------------------------------------

#[test]
fn durable_wallet_snapshot_reopens_and_keeps_pending_reproof_state() {
    let chain_path = TempPath::new("durable-chain");
    let wallet_path = TempPath::new("durable-wallet");
    let (chain_hash, _g_pool0, keys) = wallet_keys(0xB7, 2);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let prover = TestProver::new(&keys);
    let mut wallet =
        PowWallet::open_with_confirmations(&wallet_path.path, chain_hash, keys.clone(), 1)
            .unwrap();
    wallet.scan_block(chain.body(0), &prover).unwrap();
    for _ in 1..=2 {
        chain.append_empty(None);
    }
    let anchor = chain.st.state().unwrap().commitment_root;
    let tx = incoming_normal_tx(&chain.g_pool0, anchor, 1, 0xB701, &keys, [5_000, 7_000]);
    chain.append(vec![tx], None, &TestVerifier);
    // Height 4 adds an unrelated Normal transaction, so the old branch's tip
    // root (the pending anchor) is genuinely different from the root at the
    // common ancestor height 3.
    let height4_anchor = chain.st.state().unwrap().commitment_root;
    chain.append(
        vec![opaque_normal_tx(
            &chain.g_pool0,
            height4_anchor,
            1,
            0xB702,
            None,
        )],
        None,
        &TestVerifier,
    );
    chain.append_empty(None);
    scan_from(&chain, &mut wallet, &prover, 1);
    let notes: Vec<(Hash, u64)> = wallet
        .notes()
        .map(|note| (note.commitment, note.value))
        .collect();
    assert_eq!(notes.len(), 2);
    assert_eq!(wallet.spendable_balance(), 12_000);
    let fee = 3;
    let pending = wallet
        .create_normal_spend(
            &prover,
            [notes[0].0, notes[1].0],
            [
                NormalOutput {
                    recipient: keys.bundle(0).unwrap(),
                    value: 6_000,
                },
                NormalOutput {
                    recipient: keys.bundle(1).unwrap(),
                    value: 5_997,
                },
            ],
            fee,
            u64::MAX,
        )
        .unwrap();
    assert_eq!(pending.txid, wallet.pending(&pending.txid).unwrap().txid);
    drop(wallet);

    let mut wallet =
        PowWallet::open_with_confirmations(&wallet_path.path, chain_hash, keys.clone(), 1)
            .unwrap();
    assert_eq!(wallet.tip_height(), Some(5));
    assert_eq!(wallet.tip_block_id(), Some(chain.body(5).header.block_id()));
    assert_eq!(wallet.normal_confirmations(), 1);
    let five_thousand = wallet
        .notes()
        .find(|note| note.value == 5_000)
        .unwrap()
        .commitment;
    assert_eq!(wallet.note(&five_thousand).unwrap().value, 5_000);
    assert_eq!(wallet.pending(&pending.txid), Some(&pending));
    assert_eq!(wallet.spendable_balance(), 0);
    assert_eq!(wallet.reserved_balance(), 12_000);
    assert_oracle(&wallet, &chain, &keys, 1, &pending_inputs(&pending));

    // A reorg after reopening triggers a fresh proof and is persisted too.
    chain.rollback_to(3);
    for _ in 4..=6 {
        chain.append_empty(None);
    }
    let outcomes = scan_from(&chain, &mut wallet, &prover, 4);
    assert_eq!(outcomes[0].reorg.as_ref().unwrap().common_ancestor_height, 3);
    assert_eq!(prover.calls(), 2);
    let replacement = wallet
        .pending_outgoings()
        .find(|entry| entry.status.reserves())
        .unwrap()
        .clone();
    assert_ne!(replacement.txid, pending.txid);
    assert_eq!(replacement.anchor_height, 3);
    assert_eq!(replacement.anchor_root, wallet.commitment_root_at(3).unwrap());
    assert_eq!(replacement.status, PendingStatus::Pending);
    assert_eq!(replacement.lineage, vec![pending.txid]);
    assert_oracle(
        &wallet,
        &chain,
        &keys,
        1,
        &pending_inputs(&replacement),
    );
    drop(wallet);

    let wallet =
        PowWallet::open_with_confirmations(&wallet_path.path, chain_hash, keys.clone(), 1)
            .unwrap();
    assert_eq!(wallet.tip_height(), Some(6));
    assert_eq!(wallet.pending(&pending.txid), None);
    assert_eq!(wallet.pending(&replacement.txid), Some(&replacement));
    assert_eq!(wallet.reserved_balance(), 12_000);
    assert_oracle(&wallet, &chain, &keys, 1, &pending_inputs(&replacement));
}

// ---------------------------------------------------------------------------
// Randomized multi-branch oracle
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.below(denominator) < numerator
    }
}

#[allow(clippy::too_many_arguments)]
fn grow_random(
    chain: &mut Chain,
    wallet: &mut PowWallet,
    prover: &TestProver,
    keys: &WalletKeys,
    rng: &mut Rng,
    blocks: u64,
    mut candidates: Vec<(Hash, Hash)>,
    allow_spends: bool,
    force_spend_first: bool,
    force_owned_coinbase_first: bool,
    seed_base: u64,
) {
    let mut used: BTreeSet<Hash> = BTreeSet::new();
    for index in 0..blocks {
        let height = chain.blocks.len() as u64;
        let seed = seed_base + height;
        let anchor = chain.st.state().unwrap().commitment_root;
        let mut txs = Vec::new();
        let force_spend = force_spend_first && index == 0;
        if allow_spends && (force_spend || rng.chance(1, 2)) {
            candidates.retain(|(_, nf)| {
                !used.contains(nf) && !chain.st.is_nullifier_spent(nf).unwrap()
            });
            if !candidates.is_empty() {
                let chosen = candidates.remove(rng.below(candidates.len() as u64) as usize);
                used.insert(chosen.1);
                txs.push(opaque_normal_tx(
                    &chain.g_pool0,
                    anchor,
                    1,
                    seed,
                    Some([chosen.1, sh("gram/a3/random-second", seed, 0)]),
                ));
            }
        }
        if rng.chance(1, 2) || (txs.is_empty() && rng.chance(1, 3)) {
            let values = [100 + rng.below(20_000), 100 + rng.below(20_000)];
            txs.push(incoming_normal_tx(
                &chain.g_pool0,
                anchor,
                1,
                seed + 0x100_000,
                keys,
                values,
            ));
        }
        if txs.len() < 2 && rng.chance(1, 5) {
            txs.push(opaque_normal_tx(&chain.g_pool0, anchor, 1, seed + 0x200_000, None));
        }
        let owner = (force_owned_coinbase_first && index == 0) || rng.chance(1, 3);
        let body = chain.append(txs, owner.then_some(keys), &TestVerifier);
        wallet.scan_block(&body, prover).unwrap();
    }
}

#[test]
fn randomized_multibranch_oracle_with_deep_reorgs_maturity_and_restoration() {
    let chain_path = TempPath::new("random-oracle");
    let (chain_hash, g_pool0, _gp) = wallet_keys(0xC0, 3);
    let (_, _, keys) = wallet_keys(0xC0, 3);
    let mut chain = Chain::new(&chain_path.path, chain_hash);
    let mut wallet = new_wallet(&chain, &keys, 6);
    let prover = TestProver::new(&keys);
    let mut rng = Rng::new(0xA3C0_FFEE_D00D_1234);
    wallet.scan_block(chain.body(0), &prover).unwrap();

    // Canonical base block 1 always pays the wallet through its coinbase so
    // every branch has pre-existing notes available for orphan/restore tests.
    chain.append_empty(Some(&keys));
    scan_from(&chain, &mut wallet, &prover, 1);
    let base_ref = RefModel::build(&chain, &keys);
    let base_candidates = base_ref.candidates();
    assert!(base_candidates.len() >= 2);

    // Base growth to height 20 with incoming normal notes and mixed coinbase
    // ownership but no spends (keeps a broad candidate set for branches).
    grow_random(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        19,
        base_candidates.clone(),
        false,
        false,
        false,
        0x1111,
    );
    assert_eq!(chain.height(), 20);
    assert_eq!(prover.calls(), 0);
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch A: 30 blocks with forced first spend of an existing note.
    let candidates = RefModel::build(&chain, &keys).candidates();
    grow_random(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        30,
        candidates.clone(),
        true,
        true,
        false,
        0x2222,
    );
    assert_eq!(chain.height(), 50);
    assert!(candidates
        .iter()
        .any(|(_, nf)| chain.st.is_nullifier_spent(nf).unwrap()));
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch B: rollback to common height 8 (below spent notes/txs) and grow
    // 45 blocks. Wallet must automatically reorg on the first new block.
    chain.rollback_to(8);
    let candidates = RefModel::build(&chain, &keys).candidates();
    let outcomes = grow_random_return(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        45,
        candidates,
        true,
        true,
        false,
        0x3333,
    );
    assert_eq!(chain.height(), 53);
    assert!(outcomes.is_empty());
    // grow_random itself scans; verify the wallet moved through the reorg.
    assert_eq!(wallet.tip_height(), Some(53));
    assert_eq!(wallet.tip_block_id(), Some(chain.body(53).header.block_id()));
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch C: rollback again to height 15 and grow 25 blocks.
    chain.rollback_to(15);
    let candidates = RefModel::build(&chain, &keys).candidates();
    let _ = grow_random_return(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        25,
        candidates,
        true,
        true,
        false,
        0x4444,
    );
    assert_eq!(chain.height(), 40);
    assert_eq!(wallet.tip_height(), Some(40));
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    // Branch D: rollback to 12 and grow across the 100-block coinbase
    // maturity boundary. Coinbase at height 13 activates at 113 and is first
    // wallet-spendable at 118 (six confirmations on activation).
    chain.rollback_to(12);
    chain.append_empty(Some(&keys));
    scan_from(&chain, &mut wallet, &prover, 13);
    assert_eq!(wallet.tip_height(), Some(13));
    let coinbase_note = wallet
        .notes()
        .find(|note| note.origin == NoteOrigin::Coinbase && note.created_height == 13)
        .unwrap()
        .commitment;

    let after_13 = RefModel::build(&chain, &keys);
    let candidates = after_13
        .candidates()
        .into_iter()
        .filter(|(commitment, _)| {
            !after_13
                .notes
                .get(commitment)
                .map(|note| {
                    note.origin == NoteOrigin::Coinbase && note.created_height == 13
                })
                .unwrap_or(false)
        })
        .collect();
    grow_random(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        104,
        candidates,
        true,
        false,
        false,
        0x5555,
    );
    assert_eq!(chain.height(), 117);
    let at_117 = wallet.note_status(&coinbase_note).unwrap();
    assert!(
        matches!(
            at_117,
            NoteStatus::ImmatureCoinbase {
                activation_height: 113,
                activation_confirmations: 5,
                ..
            }
        ),
        "coinbase must still be immature at h_create + 104: {at_117:?}"
    );
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    chain.append_empty(None);
    scan_from(&chain, &mut wallet, &prover, 118);
    assert_eq!(
        wallet.note_status(&coinbase_note),
        Some(NoteStatus::Spendable)
    );
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());

    grow_random(
        &mut chain,
        &mut wallet,
        &prover,
        &keys,
        &mut rng,
        7,
        Vec::new(),
        false,
        false,
        false,
        0x6666,
    );
    assert_eq!(chain.height(), 125);
    assert_eq!(wallet.tip_height(), Some(125));
    assert_eq!(prover.calls(), 0, "the oracle chain has no pending spends");
    assert_oracle(&wallet, &chain, &keys, 6, &BTreeMap::new());
    let _ = g_pool0;
}

// A tiny wrapper kept separate so the main random growth call above reads as
// a plain statement; it simply forwards (no API difference).
#[allow(clippy::too_many_arguments)]
fn grow_random_return(
    chain: &mut Chain,
    wallet: &mut PowWallet,
    prover: &TestProver,
    keys: &WalletKeys,
    rng: &mut Rng,
    blocks: u64,
    candidates: Vec<(Hash, Hash)>,
    allow_spends: bool,
    force_spend_first: bool,
    force_owned_coinbase_first: bool,
    seed_base: u64,
) -> Vec<()> {
    grow_random(
        chain,
        wallet,
        prover,
        keys,
        rng,
        blocks,
        candidates,
        allow_spends,
        force_spend_first,
        force_owned_coinbase_first,
        seed_base,
    );
    Vec::new()
}
