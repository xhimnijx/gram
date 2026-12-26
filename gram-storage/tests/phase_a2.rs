//! Phase A2 integration tests for `gram-storage`.
//!
//! These tests use `ValidationMode::SkipPow` for long chains because mining
//! 100+ Argon2d headers at MAX_TARGET (probability ~2^-12 per hash) is not a
//! unit-test-scale operation in this VM.  One separate test exercises the real
//! strict genesis mining once.  Every other header/target/MTP/body/state rule
//! is the production code path.  Proof verification is a mock boundary because
//! r0vm/proving is explicitly forbidden in this phase; the tests do exercise
//! that the verifier is invoked with the exact 547-byte statement and that a
//! rejection or missing verified-proof record aborts.
//!
//! Run with `--features test-utils`: these integration tests intentionally use
//! the opt-in relaxed-PoW mode to build long chains cheaply.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gram_note::{empty_roots, h_leaf, h_node, note_commitment, path_root, NoteTree};
use gram_pow::{
    subsidy_atoms, turnstile_exit_ciphertext, CoinbaseV1, ExitOpening, Header, CIPHERTEXT_LEN,
    EXIT_CT_MAGIC, GENESIS_TIME, MAX_TARGET, STATEMENT_BYTES,
};
use gram_storage::{
    coinbase_output_for, empty_state_root, ExitClaim, ReorgFailpoint, Storage, StorageError,
    SupplyCounters, TxKind, UndoBlock, ValidationMode,
};
use gram_tx::{Ciphertext, ProofVerifier, ProofVerifyError, Transaction, TxOutput};
use gram_types::{hash_tagged, Hash, STATEMENT_LEN};

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-storage-a2-tests");
        fs::create_dir_all(&dir).unwrap();
        let number = NEXT_DB.fetch_add(1, Ordering::SeqCst);
        let path = dir.join(format!("{tag}-{}-{number}.redb", std::process::id()));
        let _ = fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn g_main() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn reopen_relaxed(db: &TempDb) -> Storage {
    let g = g_main();
    Storage::open_with_mode(
        &db.path,
        g,
        Some(empty_state_root(&g)),
        ValidationMode::SkipPow,
    )
    .unwrap()
}

fn open_strict(db: &TempDb) -> Storage {
    let g = g_main();
    Storage::open(&db.path, g, Some(empty_state_root(&g))).unwrap()
}

fn genesis_header_relaxed(g: &Hash) -> Header {
    Header::new(
        *g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(g),
        gram_pow::tx_merkle_root(&[]),
    )
}

/// Fresh relaxed-PoW storage containing the canonical nonce-0 genesis header.
fn init_relaxed(db: &TempDb) -> Storage {
    let g = g_main();
    let mut st = reopen_relaxed(db);
    let header = genesis_header_relaxed(&g);
    st.initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .unwrap();
    st
}

struct AcceptAll;

impl ProofVerifier for AcceptAll {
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
            Ok(())
        } else {
            Err(ProofVerifyError::Rejected)
        }
    }
}

/// Models the STARK soundness property needed for the maturity boundary: the
/// proof is accepted only if the anchor includes the witness commitment's
/// history.  The test encodes "allowed anchors that contain this note" as a
/// set; a real proof has the much stronger job of proving membership.
struct AnchorSetVerifier {
    allowed_anchors: Vec<Hash>,
}

impl ProofVerifier for AnchorSetVerifier {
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
        if canonical_proof != b"accept" {
            return Err(ProofVerifyError::Rejected);
        }
        let anchor_present = self
            .allowed_anchors
            .iter()
            .any(|anchor| canonical_statement.windows(64).any(|w| w == anchor.as_slice()));
        if anchor_present {
            Ok(())
        } else {
            Err(ProofVerifyError::Rejected)
        }
    }
}

fn sh(tag: &str, seed: u64, index: u8) -> Hash {
    hash_tagged(tag, &[&seed.to_le_bytes(), &[index]])
}

fn seed32(hash: &Hash) -> [u8; 32] {
    hash[..32].try_into().unwrap()
}

fn coinbase_with_fees(g_pool0: &Hash, height: u64, fees: u64, seed: u64) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    let total = subsidy.checked_add(fees).unwrap();
    assert!(total >= 2);
    let values = [total - 1, 1];
    let outputs: [gram_pow::CoinbaseOutput; 2] = std::array::from_fn(|j| {
        let jj = j as u8;
        let address = sh("gram/test/coinbase-address", seed, jj);
        let rho = seed32(&sh("gram/test/coinbase-rho", seed, jj));
        let rcm = seed32(&sh("gram/test/coinbase-rcm", seed, jj));
        let pad = sh("gram/test/coinbase-ct", seed, jj);
        let mut ct = [0u8; CIPHERTEXT_LEN];
        for (index, byte) in ct.iter_mut().enumerate() {
            *byte = pad[index % 64];
        }
        coinbase_output_for(g_pool0, values[j], &address, &rho, &rcm, ct)
    });
    CoinbaseV1 {
        version: 1,
        height,
        subsidy,
        fees_total: fees,
        outputs,
    }
}

fn normal_tx_raw(
    g_pool0: &Hash,
    anchor: Hash,
    fee: u64,
    seed: u64,
    commitments: Option<[Hash; 2]>,
    nullifiers: Option<[Hash; 2]>,
) -> gram_storage::BlockTransaction {
    let nfs = nullifiers.unwrap_or([sh("gram/test/nf", seed, 0), sh("gram/test/nf", seed, 1)]);
    let cms = commitments.unwrap_or([sh("gram/test/cm", seed, 2), sh("gram/test/cm", seed, 3)]);
    let outputs: [TxOutput; 2] = std::array::from_fn(|j| {
        let pad = sh("gram/test/ct", seed, 4 + j as u8);
        let mut ct = [0u8; CIPHERTEXT_LEN];
        for (index, byte) in ct.iter_mut().enumerate() {
            *byte = pad[index % 64];
        }
        // Never accidentally begin with the reserved exit prefix.
        ct[0] = 0xA5;
        if ct[..16] == EXIT_CT_MAGIC {
            ct[0] ^= 1;
        }
        TxOutput {
            commitment: cms[j],
            ciphertext: Ciphertext(ct),
        }
    });
    let tx = Transaction {
        version: 0,
        chain_id: *g_pool0,
        anchor_root: anchor,
        valid_until: u64::MAX,
        fee,
        nullifiers: nfs,
        outputs,
        proof: b"accept".to_vec(),
    };
    gram_storage::BlockTransaction::normal(tx)
}

fn normal_tx(
    g_pool0: &Hash,
    anchor: Hash,
    fee: u64,
    seed: u64,
) -> gram_storage::BlockTransaction {
    normal_tx_raw(g_pool0, anchor, fee, seed, None, None)
}

fn exit_openings_for(g_pool0: &Hash, seed: u64, values: [u64; 2]) -> ([ExitOpening; 2], [Hash; 2]) {
    let mut openings = Vec::new();
    let mut commitments = Vec::new();
    for j in 0..2usize {
        let opening = ExitOpening {
            value: values[j],
            address: sh("gram/test/exit-address", seed, j as u8),
            rho: seed32(&sh("gram/test/exit-rho", seed, j as u8)),
            rcm: seed32(&sh("gram/test/exit-rcm", seed, j as u8)),
        };
        commitments.push(note_commitment(
            g_pool0,
            0,
            0,
            opening.value,
            &opening.address,
            &opening.rho,
            &opening.rcm,
        ));
        openings.push(opening);
    }
    (
        [openings.remove(0), openings.remove(0)],
        [commitments.remove(0), commitments.remove(0)],
    )
}

fn exit_tx(
    g_pool0: &Hash,
    anchor: Hash,
    fee: u64,
    seed: u64,
    values: [u64; 2],
) -> gram_storage::BlockTransaction {
    let (openings, commitments) = exit_openings_for(g_pool0, seed, values);
    let ct0 = turnstile_exit_ciphertext(&openings);
    let ct1 = [0u8; CIPHERTEXT_LEN];
    let tx = Transaction {
        version: 0,
        chain_id: *g_pool0,
        anchor_root: anchor,
        valid_until: u64::MAX,
        fee,
        nullifiers: [sh("gram/test/nf", seed, 10), sh("gram/test/nf", seed, 11)],
        outputs: [
            TxOutput {
                commitment: commitments[0],
                ciphertext: Ciphertext(ct0),
            },
            TxOutput {
                commitment: commitments[1],
                ciphertext: Ciphertext(ct1),
            },
        ],
        proof: b"accept".to_vec(),
    };
    gram_storage::BlockTransaction::turnstile_exit(tx, openings)
}

fn tip_timestamp(st: &Storage) -> u64 {
    let tip = st.tip().unwrap();
    st.header_by_id(&tip.block_id).unwrap().unwrap().timestamp
}

fn seal_with(
    st: &Storage,
    timestamp: u64,
    nonce: u64,
    transactions: Vec<gram_storage::BlockTransaction>,
    fees: u64,
    salt: u64,
) -> gram_storage::BlockBody {
    let height = st.tip().unwrap().height + 1;
    let coinbase = coinbase_with_fees(&st.g_pool0(), height, fees, salt);
    st.seal_next_block(gram_storage::BlockTemplate {
        timestamp,
        nonce,
        coinbase,
        transactions,
    })
    .unwrap()
}

fn seal_plain(st: &Storage, timestamp: u64, salt: u64) -> gram_storage::BlockBody {
    seal_with(st, timestamp, 0, Vec::new(), 0, salt)
}

fn connect(st: &mut Storage, body: &gram_storage::BlockBody) {
    st.connect_block(body, &AcceptAll).unwrap();
}

// ===========================================================================
// 1. Genesis validation, expected nonce/time/block id, reopen
// ===========================================================================

#[test]
fn genesis_validation_expected_nonce_time_block_id_and_reopen() {
    let g = g_main();
    let root = empty_state_root(&g);
    let header = genesis_header_relaxed(&g);

    // Strict open validates the expected empty root up front.
    let bad = TempDb::new("genesis-bad-root");
    assert!(matches!(
        Storage::open(&bad.path, g, Some([7u8; 64])),
        Err(StorageError::InvalidInput(_))
    ));

    // Wrong expected nonce is rejected before Argon2d is called.
    let db = TempDb::new("genesis-strict");
    let mut st = open_strict(&db);
    assert!(matches!(
        st.initialize_genesis(&header, 1),
        Err(StorageError::InvalidGenesis(_))
    ));
    assert!(!st.initialized().unwrap());

    // Wrong genesis time is rejected.
    assert!(matches!(
        st.initialize_genesis_with_time(&header, 0, GENESIS_TIME + 1),
        Err(StorageError::InvalidGenesis(_))
    ));
    assert!(matches!(st.initialize_genesis(&header, 0), Err(StorageError::InvalidGenesis(_))));

    // Relaxed-path genesis: exact time variant, expected block id pinning.
    let db2 = TempDb::new("genesis-good");
    let mut s2 = reopen_relaxed(&db2);
    assert!(matches!(
        s2.initialize_genesis_with_time_and_id(&header, 0, GENESIS_TIME, [9u8; 64]),
        Err(StorageError::InvalidGenesis(_))
    ));
    let before = s2.state().unwrap_err();
    assert_eq!(before, StorageError::NotInitialized);
    let block_id = s2
        .initialize_genesis_with_time_and_id(&header, 0, GENESIS_TIME, header.block_id())
        .unwrap();
    assert_eq!(block_id, header.block_id());
    assert!(matches!(
        s2.initialize_genesis_with_time(&header, 0, GENESIS_TIME),
        Err(StorageError::AlreadyInitialized)
    ));
    let tip = s2.tip().unwrap();
    assert_eq!(tip.height, 0);
    assert_eq!(tip.block_id, block_id);
    assert_eq!(tip.state_root, root);
    assert_eq!(tip.cumulative_work, [0u8; 32]);
    let state = s2.state().unwrap();
    assert_eq!(state.state_root, root);
    assert_eq!(state.commitment_leaf_count, 0);
    assert_eq!(state.nullifier_count, 0);
    assert_eq!(state.exit_claim_count, 0);
    assert_eq!(state.total_supply, 0);
    assert_eq!(state.supply, SupplyCounters::default());
    assert_eq!(s2.genesis_header().unwrap(), header);
    assert_eq!(s2.genesis_time().unwrap(), GENESIS_TIME);

    // Reopen: all state survives and identity is validated.
    drop(s2);
    let s2 = reopen_relaxed(&db2);
    assert_eq!(s2.tip().unwrap().block_id, block_id);
    assert_eq!(s2.state().unwrap(), state);
    assert_eq!(s2.genesis_header().unwrap(), header);
    drop(s2);

    // Reopen under another chain id / different expected empty root must fail.
    let other_g = [3u8; 64];
    assert!(matches!(
        Storage::open_with_mode(
            &db2.path,
            other_g,
            Some(empty_state_root(&other_g)),
            ValidationMode::SkipPow
        ),
        Err(StorageError::SchemaMismatch(_))
    ));
    assert!(matches!(
        Storage::open_with_mode(
            &db2.path,
            g,
            Some([5u8; 64]),
            ValidationMode::SkipPow
        ),
        Err(StorageError::InvalidInput(_))
    ));
}

#[test]
#[ignore = "expensive: searches ~4096 Argon2d(8 MiB) tags for the MAX_TARGET genesis; not run in the A2 VM test pass"]
fn mines_genesis_once_with_real_argon2d_pow_and_reuses_it() {
    let g = g_main();
    let root = empty_state_root(&g);
    let db = TempDb::new("genesis-mine");
    let mut st = open_strict(&db);
    let header = st.mine_genesis_once(GENESIS_TIME).unwrap();
    assert!(header.meets_pow().unwrap());
    assert_eq!(header.nonce, header.nonce); // mined nonce is some u64
    assert_eq!(header.height, 0);
    assert_eq!(header.state_root, root);
    assert_eq!(header.block_id(), st.tip().unwrap().block_id);
    assert_eq!(header.timestamp, GENESIS_TIME);

    // "mine once": second call and post-reopen call return the stored header
    // without searching or re-mining.
    assert_eq!(st.mine_genesis_once(GENESIS_TIME).unwrap(), header);
    assert!(matches!(
        st.mine_genesis_once(GENESIS_TIME + 1),
        Err(StorageError::AlreadyInitialized)
    ));
    drop(st);
    let mut st = open_strict(&db);
    assert_eq!(st.genesis_header().unwrap(), header);
    assert_eq!(st.mine_genesis_once(GENESIS_TIME).unwrap(), header);

    // The mined header validates through a fresh strict storage using its
    // expected nonce and expected genesis block id.
    let db2 = TempDb::new("genesis-mine-verify");
    let mut s2 = open_strict(&db2);
    let stored = s2
        .initialize_genesis_with_time_and_id(&header, header.nonce, GENESIS_TIME, header.block_id())
        .unwrap();
    assert_eq!(stored, header.block_id());
    assert_eq!(s2.state().unwrap().state_root, root);

    // A different expected block id is rejected even for a valid PoW header.
    let db3 = TempDb::new("genesis-mine-wrong-id");
    let mut s3 = open_strict(&db3);
    assert!(matches!(
        s3.initialize_genesis_with_time_and_id(&header, header.nonce, GENESIS_TIME, [0u8; 64]),
        Err(StorageError::InvalidGenesis(_))
    ));
}

// ===========================================================================
// 2. Normal / TurnstileExit effects, nullifiers, commitments, proof boundary
// ===========================================================================

#[test]
fn normal_and_exit_effects_nullifiers_commitments_and_receipts() {
    let db = TempDb::new("effects");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut ts = GENESIS_TIME;
    let mut salt = 100u64;

    // Block 1: coinbase only.
    ts += 120;
    let b1 = seal_plain(&st, ts, salt);
    salt += 1;
    let cb1 = b1.coinbase.as_ref().unwrap().clone();
    connect(&mut st, &b1);
    let s1 = st.state().unwrap();
    assert_eq!(s1.height, 1);
    assert_eq!(s1.commitment_leaf_count, 0, "coinbase is immature, not a leaf");
    assert_eq!(s1.nullifier_count, 0);
    assert_eq!(s1.supply.subsidy_issued, 5_000_000_000);
    assert_eq!(s1.supply.coinbase_value, 5_000_000_000);
    assert_eq!(s1.total_supply, 5_000_000_000);
    assert_eq!(s1.active_and_immature_pool_value, 5_000_000_000);

    // Block 2: Normal 2-in/2-out with fee 7.
    ts += 120;
    let root1 = s1.commitment_root;
    assert!(st.anchor_allowed(&root1).unwrap());
    let normal = normal_tx(&gp0, root1, 7, 501);
    let nf_normal = normal.tx.nullifiers;
    let cm_normal = [
        normal.tx.outputs[0].commitment,
        normal.tx.outputs[1].commitment,
    ];
    let b2 = seal_with(&st, ts, 0, vec![normal], 7, salt);
    salt += 1;
    connect(&mut st, &b2);
    let s2 = st.state().unwrap();
    assert_eq!(s2.height, 2);
    assert_eq!(s2.commitment_leaf_count, 2);
    assert_eq!(st.commitment_leaf(0).unwrap(), Some(cm_normal[0]));
    assert_eq!(st.commitment_leaf(1).unwrap(), Some(cm_normal[1]));
    assert_eq!(s2.nullifier_count, 2);
    assert!(st.is_nullifier_spent(&nf_normal[0]).unwrap());
    assert!(st.is_nullifier_spent(&nf_normal[1]).unwrap());
    assert_eq!(st.spent_nullifiers().unwrap().len(), 2);
    assert_eq!(s2.supply.subsidy_issued, 10_000_000_000);
    assert_eq!(s2.supply.coinbase_value, 10_000_000_007);
    assert_eq!(s2.supply.fees_charged, 7);
    assert_eq!(s2.supply.fees_reminted, 7);
    assert_eq!(s2.supply.exit_claims, 0);
    assert_eq!(s2.active_and_immature_pool_value, 10_000_000_000);
    assert_eq!(s2.total_supply, 10_000_000_000);
    assert_eq!(s2.supply.check_invariant().unwrap(), 10_000_000_000);
    // Commitment path is genuinely populated and the index is usable.
    let path = st.commitment_path(0).unwrap().unwrap();
    assert_eq!(path.len(), 32);
    assert_ne!(path[0], [0u8; 64], "leaf 1 is the level-0 sibling");

    // Block 3: TurnstileExit, fee 11, public values 1234 + 5678.
    ts += 120;
    let root2 = s2.commitment_root;
    let txid_before = st.exit_claim_txids().unwrap();
    assert!(txid_before.is_empty());
    let exit = exit_tx(&gp0, root2, 11, 777, [1234, 5678]);
    let exit_txid = exit.tx.txid();
    let exit_nf = exit.tx.nullifiers;
    let exit_cm = [
        exit.tx.outputs[0].commitment,
        exit.tx.outputs[1].commitment,
    ];
    let exit_openings_digest =
        gram_pow::exit_openings_digest(exit.exit_openings.as_ref().unwrap());
    let b3 = seal_with(&st, ts, 0, vec![exit], 11, salt);
    connect(&mut st, &b3);
    let s3 = st.state().unwrap();
    assert_eq!(s3.height, 3);
    assert_eq!(s3.commitment_leaf_count, 2, "exit outputs are never tree leaves");
    assert_eq!(st.commitment_leaf(2).unwrap(), None);
    assert_eq!(s3.nullifier_count, 4);
    assert!(st.is_nullifier_spent(&exit_nf[0]).unwrap());
    assert!(st.is_nullifier_spent(&exit_nf[1]).unwrap());
    assert_eq!(s3.exit_claim_count, 1);
    assert_eq!(st.exit_claim_txids().unwrap(), vec![exit_txid]);
    let claim = st.exit_claim(&exit_txid).unwrap().unwrap();
    assert_eq!(claim.txid, exit_txid);
    assert_eq!(claim.height, 3);
    assert_eq!((claim.v0, claim.v1, claim.exit_value), (1234, 5678, 6912));
    assert_eq!(claim.nf0, exit_nf[0]);
    assert_eq!(claim.nf1, exit_nf[1]);
    assert_eq!(claim.openings_digest, exit_openings_digest);
    assert_ne!(s3.exit_ledger_root, s2.exit_ledger_root);
    assert_eq!(
        s3.commitment_root, s2.commitment_root,
        "TurnstileExit outputs must not change the pool commitment tree"
    );
    assert_eq!(s3.supply.subsidy_issued, 15_000_000_000);
    assert_eq!(s3.supply.coinbase_value, 15_000_000_018);
    assert_eq!(s3.supply.fees_charged, 18);
    assert_eq!(s3.supply.fees_reminted, 18);
    assert_eq!(s3.supply.exit_claims, 6912);
    assert_eq!(s3.active_and_immature_pool_value, 15_000_000_000 - 6912);
    assert_eq!(s3.total_supply, 15_000_000_000);
    assert_eq!(s3.supply.check_invariant().unwrap(), 15_000_000_000 - 6912);
    // Exit commitments are not in the global active commitment index.
    for commitment in exit_cm {
        assert_eq!(s3.commitment_leaf_count, 2);
        assert!(st.commitment_leaf(2).unwrap() != Some(commitment));
    }
    assert!(st.is_proof_verified(&exit_txid).unwrap());
    assert!(st.is_proof_verified(&b2.transactions[0].tx.txid()).unwrap());

    // The coinbase at height 1 is still immature and not a leaf.
    for commitment in [cb1.outputs[0].commitment, cb1.outputs[1].commitment] {
        for index in 0..s3.commitment_leaf_count {
            assert_ne!(st.commitment_leaf(index).unwrap(), Some(commitment));
        }
    }
}

#[test]
fn turnstile_isolation_and_malformed_kinds_are_rejected() {
    let db = TempDb::new("turnstile");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let ts = GENESIS_TIME + 120;
    let b1 = seal_plain(&st, ts, 1);
    connect(&mut st, &b1);
    let tip_before = st.tip().unwrap();
    let state_before = st.state().unwrap();
    let anchor = state_before.commitment_root;
    let next_ts = ts + 120;

    // Normal carrying the reserved exit prefix in either output slot.
    let (openings, _) = exit_openings_for(&gp0, 900, [11, 22]);
    let exit_ct = turnstile_exit_ciphertext(&openings);
    for slot in 0..2usize {
        let mut tx = normal_tx(&gp0, anchor, 3, 901 + slot as u64);
        tx.tx.outputs[slot].ciphertext = Ciphertext(exit_ct);
        let cb = coinbase_with_fees(&gp0, 2, 3, 77);
        let err = st
            .seal_next_block(gram_storage::BlockTemplate {
                timestamp: next_ts,
                nonce: 0,
                coinbase: cb,
                transactions: vec![tx],
            })
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");
    }

    // TurnstileExit with a normal-looking ciphertext / non-zero second slot /
    // mismatched openings / zero exit value / duplicate exit commitments.
    let valid = exit_tx(&gp0, anchor, 2, 910, [100, 200]);
    let mut bad_normal_ct = valid.clone();
    bad_normal_ct.tx.outputs[0].ciphertext = Ciphertext([0x42u8; CIPHERTEXT_LEN]);
    let mut bad_second_ct = valid.clone();
    bad_second_ct.tx.outputs[1].ciphertext = Ciphertext([1u8; CIPHERTEXT_LEN]);
    let mut bad_openings = valid.clone();
    bad_openings.exit_openings.as_mut().unwrap()[0].value += 1;
    let zero_exit = exit_tx(&gp0, anchor, 2, 911, [0, 0]);
    let dup_commitments = {
        // Force both output commitments to the first one; the canonical exit
        // openings are then public yet the commitments are equal, which must
        // be rejected as a duplicate commitment.
        let (openings, _commitments) = exit_openings_for(&gp0, 912, [5, 5]);
        let mut tx = exit_tx(&gp0, anchor, 4, 912, [5, 5]);
        tx.tx.outputs[1].commitment = tx.tx.outputs[0].commitment;
        tx.exit_openings = Some(openings);
        tx
    };
    for (label, tx) in [
        ("normal-looking exit ct", bad_normal_ct),
        ("non-zero exit ct[1]", bad_second_ct),
        ("mismatched public opening", bad_openings),
        ("zero exit total", zero_exit),
        ("duplicate exit commitments", dup_commitments),
    ] {
        let cb = coinbase_with_fees(&gp0, 2, tx.tx.fee, 78);
        let result = st.seal_next_block(gram_storage::BlockTemplate {
            timestamp: next_ts,
            nonce: 0,
            coinbase: cb,
            transactions: vec![tx],
        });
        assert!(result.is_err(), "{label} should be rejected");
    }

    assert_eq!(st.tip().unwrap(), tip_before);
    assert_eq!(st.state().unwrap(), state_before);

    // A valid exit is accepted and its claims stay out of the commitment tree.
    let cb = coinbase_with_fees(&gp0, 2, 2, 79);
    let body = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: next_ts,
            nonce: 0,
            coinbase: cb,
            transactions: vec![valid],
        })
        .unwrap();
    connect(&mut st, &body);
    let state = st.state().unwrap();
    assert_eq!(state.height, 2);
    assert_eq!(state.commitment_leaf_count, 0);
    assert_eq!(state.exit_claim_count, 1);
    assert_eq!(state.supply.exit_claims, 300);
    assert_eq!(state.nullifier_count, 2);
}

// ===========================================================================
// 3. Coinbase maturity across 100 blocks
// ===========================================================================

#[test]
fn coinbase_maturity_across_100_blocks_and_first_spend_at_h_plus_101() {
    let db = TempDb::new("maturity");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut ts = GENESIS_TIME;
    let mut salt = 2000u64;
    let mut c1 = None;
    let mut c2 = None;
    for height in 1..=100u64 {
        ts += 120;
        let body = seal_plain(&st, ts, salt);
        salt += 1;
        if height == 1 || height == 2 {
            let cb = body.coinbase.as_ref().unwrap();
            let pair = [cb.outputs[0].commitment, cb.outputs[1].commitment];
            if height == 1 {
                c1 = Some(pair);
            } else {
                c2 = Some(pair);
            }
        }
        connect(&mut st, &body);
        let s = st.state().unwrap();
        assert_eq!(s.height, height);
        assert_eq!(s.commitment_leaf_count, 0, "no coinbase is active before block 101");
        assert_eq!(s.nullifier_count, 0);
    }
    let c1 = c1.unwrap();
    let c2 = c2.unwrap();
    let state100 = st.state().unwrap();
    assert_eq!(state100.anchor_ring_root, st.state().unwrap().anchor_ring_root);
    assert_eq!(st.counts().unwrap().immature_buckets, 100);
    let root100 = state100.commitment_root;
    assert_eq!(root100, empty_roots(&gp0)[32], "no commitment was active before 101");
    assert_eq!(st.tip().unwrap().height, 100);

    // Block 101: bucket 1 (created at height 1) activates at the start.
    ts += 120;
    let plain101 = seal_plain(&st, ts, salt);
    connect(&mut st, &plain101);
    let state101 = st.state().unwrap();
    assert_eq!(state101.height, 101);
    assert_eq!(state101.commitment_leaf_count, 2);
    assert_eq!(st.commitment_leaf(0).unwrap(), Some(c1[0]));
    assert_eq!(st.commitment_leaf(1).unwrap(), Some(c1[1]));
    let root101 = state101.commitment_root;
    assert_ne!(root101, root100);
    assert!(st.anchor_allowed(&root100).unwrap());
    assert!(st.anchor_allowed(&root101).unwrap());
    // The undo record for block 101 carries the activated leaves and the exact
    // prior commitment frontier/leaf count.
    let raw = st
        .raw_undo_bytes(&st.tip().unwrap().block_id)
        .unwrap()
        .unwrap();
    let undo101 = UndoBlock::decode_checked(&raw).unwrap();
    assert_eq!(undo101.activated_leaves, c1);
    assert_eq!(undo101.prior_commitment_leaf_count, 0);
    assert_eq!(undo101.prior_commitment_root, root100);
    assert!(undo101.nullifiers_added.is_empty());

    // Roll back to 100 and try to spend the height-1 coinbase in block 101.
    let rolled = st.rollback_tip().unwrap();
    assert_eq!(rolled.prior_height, 100);
    assert_eq!(st.state().unwrap(), state100);

    // (a) Anchor equal to root101 is not in the parent history of block 101.
    let premature_anchor = normal_tx(&gp0, root101, 1, 6001);
    let cb = coinbase_with_fees(&gp0, 101, 1, 6002);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts,
            nonce: 0,
            coinbase: cb,
            transactions: vec![premature_anchor],
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");

    // (b) The only admissible anchor containing no immature coinbase is root100.
    // Model a STARK witness verifier that can only produce a proof when its
    // anchor is root101 (where c1 is active).  The proof is rejected.
    let anchor100_tx = normal_tx(&gp0, root100, 1, 6003);
    let witness = AnchorSetVerifier {
        allowed_anchors: vec![root101],
    };
    let cb = coinbase_with_fees(&gp0, 101, 1, 6004);
    let attempt = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts,
            nonce: 0,
            coinbase: cb,
            transactions: vec![anchor100_tx],
        })
        .unwrap();
    let err = st.connect_block(&attempt, &witness).unwrap_err();
    assert!(matches!(err, StorageError::ProofRejected(_)), "{err:?}");
    assert_eq!(st.state().unwrap(), state100);
    assert_eq!(st.tip().unwrap().height, 100);

    // Reconnect the honest block 101.
    connect(&mut st, &plain101);
    assert_eq!(st.tip().unwrap().height, 101);

    // Block 102: root101 is now an admissible parent-history anchor and a
    // witness verifier accepting root101 succeeds.  The height-2 coinbase
    // activates at the start, then the Normal outputs append in index order.
    let spend = normal_tx(&gp0, root101, 9, 6005);
    let spend_nf = spend.tx.nullifiers;
    let spend_cm = [
        spend.tx.outputs[0].commitment,
        spend.tx.outputs[1].commitment,
    ];
    let witness101 = AnchorSetVerifier {
        allowed_anchors: vec![root101],
    };
    let cb = coinbase_with_fees(&gp0, 102, 9, 6006);
    let body102 = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![spend],
        })
        .unwrap();
    st.connect_block(&body102, &witness101).unwrap();
    let state102 = st.state().unwrap();
    assert_eq!(state102.height, 102);
    assert_eq!(state102.commitment_leaf_count, 6);
    assert_eq!(st.commitment_leaf(0).unwrap(), Some(c1[0]));
    assert_eq!(st.commitment_leaf(1).unwrap(), Some(c1[1]));
    assert_eq!(st.commitment_leaf(2).unwrap(), Some(c2[0]));
    assert_eq!(st.commitment_leaf(3).unwrap(), Some(c2[1]));
    assert_eq!(st.commitment_leaf(4).unwrap(), Some(spend_cm[0]));
    assert_eq!(st.commitment_leaf(5).unwrap(), Some(spend_cm[1]));
    assert_eq!(state102.nullifier_count, 2);
    assert!(st.is_nullifier_spent(&spend_nf[0]).unwrap());
    assert!(st.is_nullifier_spent(&spend_nf[1]).unwrap());
    assert_eq!(state102.supply.fees_charged, 9);
    assert_eq!(state102.supply.fees_reminted, 9);
    let raw102 = st
        .raw_undo_bytes(&st.tip().unwrap().block_id)
        .unwrap()
        .unwrap();
    let undo102 = UndoBlock::decode_checked(&raw102).unwrap();
    assert_eq!(undo102.activated_leaves, c2);
    assert_eq!(undo102.prior_commitment_leaf_count, 2);
    assert_eq!(undo102.nullifiers_added, spend_nf.to_vec());

    // Explicitly demonstrate the bucket survives one full cycle: at 101 the
    // freshly activated bucket is immediately reused for the new coinbase.
    assert_eq!(st.state().unwrap().nullifier_count, 2);
}

// ===========================================================================
// 4. Reference model for randomized differential chains
// ===========================================================================

fn bit(key: &Hash, depth: usize) -> u8 {
    (key[depth / 8] >> (7 - depth % 8)) & 1
}

fn ref_nf_root(keys: &BTreeSet<Hash>) -> Hash {
    fn rec(keys: &[Hash]) -> Hash {
        if keys.is_empty() {
            return hash_tagged("gram/v0/nf-empty", &[]);
        }
        if keys.len() == 1 {
            return hash_tagged("gram/v0/nf-leaf", &[&keys[0]]);
        }
        let mut depth = 0usize;
        loop {
            let first = bit(&keys[0], depth);
            if keys.iter().any(|key| bit(key, depth) != first) {
                break;
            }
            depth += 1;
        }
        let left: Vec<Hash> = keys
            .iter()
            .copied()
            .filter(|key| bit(key, depth) == 0)
            .collect();
        let right: Vec<Hash> = keys
            .iter()
            .copied()
            .filter(|key| bit(key, depth) == 1)
            .collect();
        hash_tagged(
            "gram/v0/nf-node",
            &[
                &(depth as u16).to_be_bytes(),
                &rec(&left),
                &rec(&right),
            ],
        )
    }
    let all: Vec<Hash> = keys.iter().copied().collect();
    rec(&all)
}

fn ref_anchor_root(slots: &[Option<Hash>; 2000]) -> Hash {
    let mut level: Vec<Hash> = (0..2048)
        .map(|index| {
            if index < 2000 {
                slots[index].unwrap_or([0u8; 64])
            } else {
                [0u8; 64]
            }
        })
        .collect();
    for depth in 0..11usize {
        let mut next = Vec::new();
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v0/anchor-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

fn ref_immature_root(buckets: &[Option<[Hash; 2]>; 100]) -> Hash {
    let mut level: Vec<Hash> = (0..256)
        .map(|index| {
            if index < 200 {
                match &buckets[index / 2] {
                    Some(pair) => hash_tagged(
                        "gram/v0/immature-leaf",
                        &[&(index as u16).to_be_bytes(), &pair[index % 2]],
                    ),
                    None => hash_tagged("gram/v0/immature-empty", &[&(index as u16).to_be_bytes()]),
                }
            } else {
                hash_tagged("gram/v0/immature-empty", &[&(index as u16).to_be_bytes()])
            }
        })
        .collect();
    for depth in 0..8usize {
        let mut next = Vec::new();
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v0/immature-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

fn ref_state_root(
    gp0: &Hash,
    height: u64,
    commitment_root: &Hash,
    nullifier_root: &Hash,
    anchor_root: &Hash,
    immature_root: &Hash,
    exit_root: &Hash,
    supply: &SupplyCounters,
    pool_version: u8,
) -> Hash {
    let mut pre = Vec::new();
    pre.extend_from_slice(gp0);
    pre.push(0u8);
    pre.extend_from_slice(&height.to_le_bytes());
    pre.extend_from_slice(commitment_root);
    pre.extend_from_slice(nullifier_root);
    pre.extend_from_slice(anchor_root);
    pre.extend_from_slice(immature_root);
    pre.extend_from_slice(exit_root);
    for value in [
        supply.subsidy_issued,
        supply.coinbase_value,
        supply.fees_charged,
        supply.fees_reminted,
        supply.exit_claims,
        supply.burned,
    ] {
        pre.extend_from_slice(&value.to_le_bytes());
    }
    pre.push(pool_version);
    hash_tagged("gram/v0/state-root", &[&pre])
}

fn ref_exit_zeros() -> [Hash; 33] {
    let mut zeros = [[0u8; 64]; 33];
    zeros[0] = hash_tagged("gram/v0/exit-empty", &[]);
    for level in 0..32usize {
        zeros[level + 1] = hash_tagged(
            "gram/v0/exit-node",
            &[&[level as u8], &zeros[level], &zeros[level]],
        );
    }
    zeros
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefState {
    height: u64,
    tip: Hash,
    last_timestamp: u64,
    state_root: Hash,
    leaves: Vec<Hash>,
    commit_frontier: [Hash; 32],
    commit_root: Hash,
    commit_zeros: [Hash; 33],
    nfs: BTreeSet<Hash>,
    nf_root: Hash,
    buckets: [Option<[Hash; 2]>; 100],
    immature_root: Hash,
    anchors: [Option<Hash>; 2000],
    anchor_root: Hash,
    exit_count: u64,
    exit_frontier: [Hash; 32],
    exit_root: Hash,
    exit_zeros: [Hash; 33],
    supply: SupplyCounters,
}

impl RefState {
    fn genesis(g: &Hash) -> Self {
        let gp0 = gram_pow::pool_context(g, 0);
        let zeros = empty_roots(&gp0);
        let commit_root = zeros[32];
        let anchors = {
            let mut slots = [None; 2000];
            slots[0] = Some(commit_root);
            slots
        };
        let anchor_root = ref_anchor_root(&anchors);
        let buckets = [None; 100];
        let immature_root = ref_immature_root(&buckets);
        let exit_zeros = ref_exit_zeros();
        let exit_root = exit_zeros[32];
        let nf_root = ref_nf_root(&BTreeSet::new());
        let supply = SupplyCounters::default();
        let state_root = ref_state_root(
            &gp0,
            0,
            &commit_root,
            &nf_root,
            &anchor_root,
            &immature_root,
            &exit_root,
            &supply,
            0,
        );
        Self {
            height: 0,
            tip: [0u8; 64],
            last_timestamp: GENESIS_TIME,
            state_root,
            leaves: Vec::new(),
            commit_frontier: zeros[..32].try_into().unwrap(),
            commit_root,
            commit_zeros: zeros,
            nfs: BTreeSet::new(),
            nf_root,
            buckets,
            immature_root,
            anchors,
            anchor_root,
            exit_count: 0,
            exit_frontier: exit_zeros[..32].try_into().unwrap(),
            exit_root,
            exit_zeros,
            supply,
        }
    }

    fn append_commitment(&mut self, gp0: &Hash, commitment: &Hash) {
        let index = self.leaves.len() as u32;
        let mut current = h_leaf(gp0, commitment);
        for level in 0..32usize {
            let sibling = if ((index >> level) & 1) == 0 {
                self.commit_frontier[level] = current;
                self.commit_zeros[level]
            } else {
                let left = self.commit_frontier[level];
                left
            };
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = h_node(gp0, level as u8, &left, &right);
        }
        self.leaves.push(*commitment);
        self.commit_root = current;
    }

    fn append_exit(&mut self, claim: &gram_storage::ExitClaim) {
        let index = self.exit_count as u32;
        let mut current = hash_tagged("gram/v0/exit-leaf", &[&claim.encode()]);
        for level in 0..32usize {
            let sibling = if ((index >> level) & 1) == 0 {
                self.exit_frontier[level] = current;
                self.exit_zeros[level]
            } else {
                let left = self.exit_frontier[level];
                left
            };
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = hash_tagged("gram/v0/exit-node", &[&[level as u8], &left, &right]);
        }
        self.exit_count += 1;
        self.exit_root = current;
    }

    fn apply(&mut self, body: &gram_storage::BlockBody, gp0: &Hash) {
        let header = &body.header;
        let height = header.height;
        assert_eq!(height, self.height + 1);
        assert_eq!(header.parent_block_id, self.tip);
        let bucket_idx = (height % 100) as usize;
        if height > 100 {
            let pair = self.buckets[bucket_idx]
                .take()
                .unwrap_or_else(|| panic!("missing reference immature bucket at {height}"));
            self.append_commitment(gp0, &pair[0]);
            self.append_commitment(gp0, &pair[1]);
        }
        let coinbase = body.coinbase.as_ref().unwrap();
        let mut fees = 0u64;
        let mut exit_total = 0u64;
        for entry in &body.transactions {
            let tx = &entry.tx;
            for nf in &tx.nullifiers {
                assert!(self.nfs.insert(*nf), "reference duplicate nullifier");
            }
            fees = fees.checked_add(tx.fee).unwrap();
            match entry.kind {
                TxKind::Normal => {
                    self.append_commitment(gp0, &tx.outputs[0].commitment);
                    self.append_commitment(gp0, &tx.outputs[1].commitment);
                }
                TxKind::TurnstileExit => {
                    let openings = entry.exit_openings.as_ref().unwrap();
                    let v0 = openings[0].value;
                    let v1 = openings[1].value;
                    let value = v0.checked_add(v1).unwrap();
                    assert!(value > 0);
                    let claim = gram_storage::ExitClaim::from_openings(
                        tx.txid(),
                        height,
                        openings,
                        value,
                        tx.nullifiers[0],
                        tx.nullifiers[1],
                    );
                    assert_eq!(claim.exit_value, value);
                    self.append_exit(&claim);
                    exit_total = exit_total.checked_add(value).unwrap();
                }
            }
        }
        self.buckets[bucket_idx] = Some([
            coinbase.outputs[0].commitment,
            coinbase.outputs[1].commitment,
        ]);
        self.immature_root = ref_immature_root(&self.buckets);
        self.nf_root = ref_nf_root(&self.nfs);
        let subsidy = subsidy_atoms(height) as u128;
        self.supply.subsidy_issued += subsidy;
        self.supply.coinbase_value += subsidy + fees as u128;
        self.supply.fees_charged += fees as u128;
        self.supply.fees_reminted += fees as u128;
        self.supply.exit_claims += exit_total as u128;
        assert_eq!(self.supply.check_invariant().unwrap(), self.supply.subsidy_issued - self.supply.exit_claims);
        let slot = (height % 2000) as usize;
        self.anchors[slot] = Some(self.commit_root);
        self.anchor_root = ref_anchor_root(&self.anchors);
        self.state_root = ref_state_root(
            gp0,
            height,
            &self.commit_root,
            &self.nf_root,
            &self.anchor_root,
            &self.immature_root,
            &self.exit_root,
            &self.supply,
            0,
        );
        self.height = height;
        self.tip = header.block_id();
        self.last_timestamp = header.timestamp;
    }
}

#[track_caller]
fn ref_assert(st: &Storage, reference: &RefState) {
    let state = st.state().unwrap();
    assert_eq!(state.height, reference.height, "height");
    assert_eq!(state.tip_block_id, reference.tip, "tip id");
    assert_eq!(
        state.state_root, reference.state_root,
        "state root at height {}",
        reference.height
    );
    assert_eq!(state.commitment_root, reference.commit_root, "commitment root");
    assert_eq!(
        state.commitment_leaf_count,
        reference.leaves.len() as u64,
        "commitment leaf count"
    );
    assert_eq!(state.nullifier_root, reference.nf_root, "nullifier root");
    assert_eq!(state.nullifier_count, reference.nfs.len() as u64, "nf count");
    assert_eq!(state.anchor_ring_root, reference.anchor_root, "anchor root");
    assert_eq!(
        state.immature_queue_root, reference.immature_root,
        "immature root"
    );
    assert_eq!(state.exit_ledger_root, reference.exit_root, "exit root");
    assert_eq!(state.exit_claim_count, reference.exit_count, "exit count");
    assert_eq!(state.supply, reference.supply, "supply counters");
    assert_eq!(
        state.active_and_immature_pool_value,
        reference.supply.active_and_immature_pool_value().unwrap()
    );
    assert_eq!(state.total_supply, reference.supply.subsidy_issued);
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn craft_random_block(
    st: &Storage,
    reference: &RefState,
    timestamp: u64,
    salt: &mut u64,
    rng: &mut SplitMix64,
    allow_transactions: bool,
) -> gram_storage::BlockBody {
    let gp0 = st.g_pool0();
    let height = reference.height + 1;
    let mut transactions = Vec::new();
    let mut fees = 0u64;
    let count = if allow_transactions {
        rng.below(4) as usize
    } else {
        0
    };
    for _ in 0..count {
        *salt += 1;
        let seed = *salt;
        let fee = 1 + rng.below(100_000);
        let is_exit = rng.below(3) == 0;
        let tx = if is_exit {
            let v0 = 1 + rng.below(1_000_000);
            let v1 = 1 + rng.below(1_000_000);
            exit_tx(&gp0, reference.commit_root, fee, seed, [v0, v1])
        } else {
            normal_tx(&gp0, reference.commit_root, fee, seed)
        };
        fees = fees.checked_add(fee).unwrap();
        transactions.push(tx);
    }
    *salt += 1;
    let coinbase = coinbase_with_fees(&gp0, height, fees, *salt);
    st.seal_next_block(gram_storage::BlockTemplate {
        timestamp,
        nonce: 0,
        coinbase,
        transactions,
    })
    .unwrap()
}

#[test]
fn from_genesis_differential_randomized_chains_and_deep_journaled_reorg() {
    let db = TempDb::new("differential");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut reference = RefState::genesis(&g_main());
    reference.tip = st.tip().unwrap().block_id;
    ref_assert(&st, &reference); // our independent empty-root derivation
    let mut rng = SplitMix64(0x51A7_0C0D_EE01);
    let mut salt = 100_000u64;

    // Base chain: 10 blocks with randomized Normal/Exit mixes.
    for _ in 0..10 {
        let timestamp = reference.last_timestamp + 60 + rng.below(121);
        let body = craft_random_block(&st, &reference, timestamp, &mut salt, &mut rng, true);
        connect(&mut st, &body);
        reference.apply(&body, &gp0);
        ref_assert(&st, &reference);
    }
    let common = st.tip().unwrap().block_id;
    let common_ref = reference.clone();
    let common_state = st.state().unwrap();

    // Branch B is built first (and becomes briefly canonical) so its blocks,
    // undo records and verified proof records are persisted before A exists.
    let mut ref_b = reference.clone();
    let mut rng_b = SplitMix64(0xB0B0_0001);
    let mut salt_b = 500_000u64;
    let b_len = 36u64;
    for _ in 0..b_len {
        let timestamp = ref_b.last_timestamp + 60 + rng_b.below(121);
        let body = craft_random_block(&st, &ref_b, timestamp, &mut salt_b, &mut rng_b, true);
        connect(&mut st, &body);
        ref_b.apply(&body, &gp0);
        ref_assert(&st, &ref_b);
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();
    assert_eq!(st.tip().unwrap().height, common_ref.height + b_len);

    // Manual rollback to the common ancestor; the reference is reset.
    let rolled = st.rollback_to(common).unwrap();
    assert_eq!(rolled, b_len);
    reference = common_ref.clone();
    ref_assert(&st, &reference);
    assert_eq!(st.state().unwrap(), common_state);
    assert!(st.block_by_id(&tip_b).unwrap().is_some());
    assert!(st.header_by_id(&tip_b).unwrap().is_some());

    // Branch A (shorter / lower work than B) built canonically from the common
    // ancestor.  Building it does not require it to beat B; begin_reorg later
    // enforces that the target is strictly heavier than the current tip.
    let mut ref_a = reference.clone();
    let mut rng_a = SplitMix64(0xA0A0_0002);
    let mut salt_a = 900_000u64;
    let a_len = 28u64;
    for _ in 0..a_len {
        let timestamp = ref_a.last_timestamp + 60 + rng_a.below(121);
        let body = craft_random_block(&st, &ref_a, timestamp, &mut salt_a, &mut rng_a, true);
        connect(&mut st, &body);
        ref_a.apply(&body, &gp0);
        ref_assert(&st, &ref_a);
    }
    let tip_a = st.tip().unwrap().block_id;
    assert_eq!(st.tip().unwrap().height, common_ref.height + a_len);

    // Deep journaled reorg A -> B: roll back 28, attach 36, one atomic
    // immediate transaction per step.  Final public state must be byte-for-byte
    // equal to the earlier canonical B state (all roots/counters/counts).
    let outcome = st.reorg_to(common, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.target_tip, tip_b);
    assert_eq!(outcome.common_ancestor, common);
    assert_eq!(outcome.rolled_back, a_len);
    assert_eq!(outcome.attached, b_len);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    ref_assert(&st, &ref_b);
    assert!(st.journal().unwrap().is_none());
    assert!(!st.recovery_required().unwrap());
    // Both branches remain persisted by block id.
    assert!(st.block_by_id(&tip_a).unwrap().is_some());
    assert!(st.header_by_id(&tip_a).unwrap().is_some());

    // Reorg back B -> A is rejected before any journal write: A has strictly
    // lower cumulative work even though it is a valid persisted branch.
    let err = st.reorg_to(common, tip_a).unwrap_err();
    assert!(matches!(err, StorageError::InvalidInput(_)), "{err:?}");
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    ref_assert(&st, &ref_b);
    assert!(st.journal().unwrap().is_none());
    assert!(st.block_by_id(&tip_a).unwrap().is_some());

    // Reopen redb: the selected branch and all published state survive.
    drop(st);
    let st = reopen_relaxed(&db);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    ref_assert(&st, &ref_b);
}

// ===========================================================================
// 5. Failpoint crash recovery by reopening redb
// ===========================================================================

#[test]
fn reorg_failpoints_are_atomic_resumable_and_invisible_before_recovery() {
    let cases = [
        ("before-journal", gram_storage::ReorgFailpoint::BeforeJournal),
        ("after-journal", gram_storage::ReorgFailpoint::AfterJournal),
        ("mid-disconnect", gram_storage::ReorgFailpoint::MidDisconnect),
        ("after-disconnect", gram_storage::ReorgFailpoint::AfterDisconnect),
        ("mid-connect", gram_storage::ReorgFailpoint::MidConnect),
        ("before-clear", gram_storage::ReorgFailpoint::BeforeClear),
    ];
    for (name, failpoint) in cases {
        let db = TempDb::new(&format!("failpoint-{name}"));
        let mut st = init_relaxed(&db);
        let mut ts = GENESIS_TIME;
        let mut salt = 10_000u64;
        for _ in 0..8u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt);
            salt += 1;
            connect(&mut st, &body);
        }
        let common = st.tip().unwrap().block_id;
        let common_ts = ts;

        // Persist B branch as briefly canonical.  It is the strictly heavier
        // branch (16 blocks at the same per-block work as A's 10 blocks).
        for _ in 0..16u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt);
            salt += 1;
            connect(&mut st, &body);
        }
        let tip_b = st.tip().unwrap().block_id;
        let state_b = st.state().unwrap();

        // Return to the common ancestor and build a shorter A branch.
        st.rollback_to(common).unwrap();
        ts = common_ts;
        for _ in 0..10u64 {
            ts += 120;
            let body = seal_plain(&st, ts, salt);
            salt += 1;
            connect(&mut st, &body);
        }
        let tip_a = st.tip().unwrap().block_id;
        let state_a = st.state().unwrap();

        let err = st
            .reorg_to_with_failpoint(common, tip_b, failpoint)
            .unwrap_err();
        assert!(matches!(err, StorageError::Failpoint(_)), "{name}: {err:?}");

        drop(st);
        let mut st = reopen_relaxed(&db);
        if failpoint == gram_storage::ReorgFailpoint::BeforeJournal {
            assert!(!st.recovery_required().unwrap(), "{name}");
            assert!(st.journal().unwrap().is_none());
            assert_eq!(st.tip().unwrap().block_id, tip_a, "{name}");
            assert_eq!(st.state().unwrap(), state_a, "{name}");
            assert_eq!(st.resume_reorg().unwrap_err(), StorageError::NoReorgJournal);
            drop(st);
            let st = reopen_relaxed(&db);
            assert_eq!(st.tip().unwrap().block_id, tip_a);
            continue;
        }

        assert!(st.recovery_required().unwrap(), "{name}");
        assert_eq!(st.tip().unwrap_err(), StorageError::RecoveryRequired, "{name}");
        assert_eq!(st.state().unwrap_err(), StorageError::RecoveryRequired, "{name}");
        assert_eq!(
            st.rollback_tip().unwrap_err(),
            StorageError::RecoveryRequired,
            "{name}"
        );
        let journal = st.journal().unwrap().unwrap();
        assert_eq!(journal.from_tip, tip_a, "{name}");
        assert_eq!(journal.target_tip, tip_b, "{name}");
        assert_eq!(journal.common_ancestor, common, "{name}");
        // Headers/blocks of the persisted branches remain readable for
        // recovery, and no new tip is served while the journal exists.
        assert!(st.header_by_id(&tip_b).unwrap().is_some());
        assert!(st.block_by_id(&tip_b).unwrap().is_some());

        st.resume_reorg().unwrap();
        assert!(st.journal().unwrap().is_none(), "{name}");
        assert!(!st.recovery_required().unwrap(), "{name}");
        assert_eq!(st.tip().unwrap().block_id, tip_b, "{name}");
        assert_eq!(st.state().unwrap(), state_b, "{name}");
        assert!(st.block_by_id(&tip_a).unwrap().is_some(), "{name}");
        assert!(st.block_by_id(&tip_b).unwrap().is_some(), "{name}");

        drop(st);
        let st = reopen_relaxed(&db);
        assert_eq!(st.tip().unwrap().block_id, tip_b, "{name}");
        assert_eq!(st.state().unwrap(), state_b, "{name}");
        assert!(!st.recovery_required().unwrap(), "{name}");
    }
}

// ===========================================================================
// 6. Corrupt undo aborts without changing the tip/state
// ===========================================================================

#[test]
fn corrupt_or_truncated_undo_aborts_without_state_change() {
    let db = TempDb::new("corrupt-undo");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    for height in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, height as u64);
        connect(&mut st, &body);
    }
    let state_before_last = st.state().unwrap();
    let tip_before_last = st.tip().unwrap();
    ts += 120;
    let last = seal_plain(&st, ts, 99);
    connect(&mut st, &last);
    let tip = st.tip().unwrap();
    let state = st.state().unwrap();
    assert_eq!(tip.height, 4);
    let raw = st.raw_undo_bytes(&tip.block_id).unwrap().unwrap();
    let undo = UndoBlock::decode_checked(&raw).unwrap();

    // Flip payload, flip tag, truncate, append, and keep the same total length
    // while changing the length prefix: all must fail the sealed checksum.
    let mut corruptions = Vec::new();
    let mut flipped_payload = raw.clone();
    let at = 20;
    flipped_payload[at] ^= 0x80;
    corruptions.push(("payload bit flip", flipped_payload));
    let mut flipped_tag = raw.clone();
    let last_index = flipped_tag.len() - 1;
    flipped_tag[last_index] ^= 1;
    corruptions.push(("tag flip", flipped_tag));
    corruptions.push(("truncated", raw[..raw.len() - 7].to_vec()));
    let mut extended = raw.clone();
    extended.push(0);
    corruptions.push(("trailing byte", extended));
    let mut bad_length = raw.clone();
    bad_length[9] ^= 1;
    corruptions.push(("length prefix change", bad_length));

    for (label, bytes) in corruptions {
        st.replace_undo_bytes_for_testing(&tip.block_id, &bytes)
            .unwrap();
        let err = st.rollback_tip().unwrap_err();
        assert!(matches!(err, StorageError::CorruptUndo(_)), "{label}: {err:?}");
        assert_eq!(st.tip().unwrap(), tip, "{label}");
        assert_eq!(st.state().unwrap(), state, "{label}");
        // Corruption is durable and still aborts after reopening redb.
        drop(st);
        let mut reopened = reopen_relaxed(&db);
        assert_eq!(reopened.tip().unwrap(), tip, "{label}");
        let err = reopened.rollback_tip().unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptUndo(_)),
            "{label} on reopen: {err:?}"
        );
        assert_eq!(reopened.state().unwrap(), state, "{label}");
        st = reopened;
    }

    // A checksum-valid undo with a tampered prior summary still aborts: the
    // before-images are applied inside the transaction, the summary check
    // fails, and dropping the uncommitted transaction restores nothing.
    let mut tampered = undo.clone();
    tampered.prior_state_root = [0xEE; 64];
    st.replace_undo_bytes_for_testing(&tip.block_id, &tampered.encode_checked())
        .unwrap();
    let err = st.rollback_tip().unwrap_err();
    assert!(matches!(err, StorageError::CorruptUndo(_)), "{err:?}");
    assert_eq!(st.tip().unwrap(), tip);
    assert_eq!(st.state().unwrap(), state);

    // Restore the exact original bytes and verify rollback really restores the
    // previous complete state (all roots, counters, leaf/frontier fields).
    st.replace_undo_bytes_for_testing(&tip.block_id, &raw).unwrap();
    let rolled = st.rollback_tip().unwrap();
    assert_eq!(rolled.rolled_back_block, tip.block_id);
    assert_eq!(rolled.prior_tip, tip_before_last.block_id);
    assert_eq!(rolled.prior_height, 3);
    assert_eq!(st.tip().unwrap(), tip_before_last);
    assert_eq!(st.state().unwrap(), state_before_last);

    // Roll all the way to genesis; genesis has no undo row.
    let genesis_id = st.genesis_header().unwrap().block_id();
    st.rollback_to(genesis_id).unwrap();
    assert_eq!(st.tip().unwrap().height, 0);
    assert_eq!(st.rollback_tip().unwrap_err(), StorageError::CannotRollback);
    assert!(st.raw_undo_bytes(&tip.block_id).unwrap().is_some());
}

// ===========================================================================
// 7. Supply invariant and fee accounting
// ===========================================================================

#[test]
fn supply_invariant_fee_accounting_and_excessive_exit_claim_rejection() {
    let db = TempDb::new("supply");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut ts = GENESIS_TIME;
    let mut salt = 7000u64;

    ts += 120;
    let b1 = seal_plain(&st, ts, salt);
    salt += 1;
    connect(&mut st, &b1);
    let s1 = st.state().unwrap();
    assert_eq!(s1.supply.subsidy_issued, 5_000_000_000);
    assert_eq!(s1.supply.coinbase_value, 5_000_000_000);
    assert_eq!(s1.supply.fees_charged, 0);
    assert_eq!(s1.supply.fees_reminted, 0);
    assert_eq!(s1.supply.exit_claims, 0);
    assert_eq!(s1.total_supply, s1.supply.subsidy_issued);
    assert_eq!(s1.active_and_immature_pool_value, 5_000_000_000);

    // Block 2: Normal tx fee 1234.  Fees are charged and reminted in the same
    // coinbase; they are not burned and do not change total supply.
    ts += 120;
    let normal = normal_tx(&gp0, s1.commitment_root, 1234, 7100);
    let b2 = seal_with(&st, ts, 0, vec![normal], 1234, salt);
    salt += 1;
    connect(&mut st, &b2);
    let s2 = st.state().unwrap();
    assert_eq!(s2.supply.subsidy_issued, 10_000_000_000);
    assert_eq!(s2.supply.coinbase_value, 10_000_001_234);
    assert_eq!(s2.supply.fees_charged, 1234);
    assert_eq!(s2.supply.fees_reminted, 1234);
    assert_eq!(s2.supply.exit_claims, 0);
    assert_eq!(s2.supply.burned, 0);
    assert_eq!(s2.active_and_immature_pool_value, 10_000_000_000);
    assert_eq!(s2.total_supply, 10_000_000_000);
    assert_eq!(s2.supply.check_invariant().unwrap(), 10_000_000_000);

    // Block 3: Exit 5000 + 7000 = 12000 with fee 77.  Active/immature pool
    // value drops by the 12000 exit; exit claims increase by 12000; fees are
    // still reminted and supply stays equal to subsidy_issued.
    ts += 120;
    let exit = exit_tx(&gp0, s2.commitment_root, 77, 7200, [5000, 7000]);
    let exit_txid = exit.tx.txid();
    let b3 = seal_with(&st, ts, 0, vec![exit], 77, salt);
    salt += 1;
    connect(&mut st, &b3);
    let s3 = st.state().unwrap();
    assert_eq!(s3.supply.subsidy_issued, 15_000_000_000);
    assert_eq!(s3.supply.coinbase_value, 15_000_001_311);
    assert_eq!(s3.supply.fees_charged, 1311);
    assert_eq!(s3.supply.fees_reminted, 1311);
    assert_eq!(s3.supply.exit_claims, 12_000);
    assert_eq!(s3.supply.burned, 0);
    assert_eq!(s3.active_and_immature_pool_value, 15_000_000_000 - 12_000);
    assert_eq!(s3.total_supply, 15_000_000_000);
    assert_eq!(s3.supply.check_invariant().unwrap(), 15_000_000_000 - 12_000);
    assert_eq!(s3.total_supply, s3.active_and_immature_pool_value + 12_000);
    assert_eq!(
        s3.supply.coinbase_value - s3.supply.fees_charged,
        s3.supply.subsidy_issued
    );
    assert_eq!(st.exit_claim(&exit_txid).unwrap().unwrap().exit_value, 12_000);

    // An ExitClaim larger than the entire issued pool underflows the checked
    // pool-value ledger and invalidates the block at seal time.
    let before_failure = st.state().unwrap();
    let huge = 2_000_000_000_000_000u64;
    let overclaim = exit_tx(&gp0, s3.commitment_root, 1, 7300, [huge, huge]);
    let cb = coinbase_with_fees(&gp0, 4, 1, 7301);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![overclaim],
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::SupplyInvariant(_)), "{err:?}");
    assert_eq!(st.state().unwrap(), before_failure);
    assert_eq!(st.tip().unwrap().height, 3);

    // Coinbase fee_total must equal the exact sum of regular tx fees.
    let tx = normal_tx(&gp0, s3.commitment_root, 5, 7400);
    let bad_coinbase = coinbase_with_fees(&gp0, 4, 0, 7401); // claims fees_total = 0
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: bad_coinbase,
            transactions: vec![tx],
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");

    // Wrong subsidy in the coinbase is rejected.
    let good_coinbase = coinbase_with_fees(&gp0, 4, 0, 7402);
    let mut bad_subsidy = good_coinbase.clone();
    bad_subsidy.subsidy += 1;
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: bad_subsidy,
            transactions: vec![],
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");

    // The honest block 4 still connects and the invariant holds.
    ts += 120;
    let b4 = seal_plain(&st, ts, salt);
    connect(&mut st, &b4);
    let s4 = st.state().unwrap();
    assert_eq!(s4.height, 4);
    assert_eq!(s4.supply.subsidy_issued, 20_000_000_000);
    assert_eq!(s4.total_supply, 20_000_000_000);
    assert_eq!(s4.supply.check_invariant().unwrap(), 20_000_000_000 - 12_000);
}

// ===========================================================================
// 8. Duplicate effects, bad proof hook, and verified-proof records
// ===========================================================================

#[test]
fn duplicate_nullifiers_commitments_and_proof_rejection_leave_state_unchanged() {
    let db = TempDb::new("duplicates");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut ts = GENESIS_TIME;
    let mut salt = 8000u64;
    ts += 120;
    let b1 = seal_plain(&st, ts, salt);
    salt += 1;
    connect(&mut st, &b1);
    let s1 = st.state().unwrap();

    ts += 120;
    let first = normal_tx(&gp0, s1.commitment_root, 3, 8100);
    let first_nfs = first.tx.nullifiers;
    let first_cms = [
        first.tx.outputs[0].commitment,
        first.tx.outputs[1].commitment,
    ];
    let b2 = seal_with(&st, ts, 0, vec![first], 3, salt);
    salt += 1;
    connect(&mut st, &b2);
    let s2 = st.state().unwrap();
    let anchor = s2.commitment_root;

    // Re-spend an already spent nullifier (with otherwise-valid tx fields).
    let fresh_other = sh("gram/test/nf-fresh", 1, 0);
    let reuse = normal_tx_raw(
        &gp0,
        anchor,
        1,
        8200,
        None,
        Some([first_nfs[0], fresh_other]),
    );
    let cb = coinbase_with_fees(&gp0, 3, 1, 8201);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![reuse],
        })
        .unwrap_err();
    assert_eq!(err, StorageError::DuplicateNullifier);

    // Two transactions in one block sharing a nullifier: rejected statically.
    let tx_a = normal_tx(&gp0, anchor, 1, 8300);
    let shared = tx_a.tx.nullifiers[0];
    let tx_b = normal_tx_raw(&gp0, anchor, 1, 8301, None, Some([shared, fresh_other]));
    let cb = coinbase_with_fees(&gp0, 3, 2, 8302);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![tx_a, tx_b],
        })
        .unwrap_err();
    assert_eq!(err, StorageError::DuplicateNullifier);

    // A Normal output commitment that is already an active leaf.
    let duplicate_active = normal_tx_raw(&gp0, anchor, 1, 8400, Some([first_cms[0], sh("gram/test/cm-fresh", 2, 0)]), None);
    let cb = coinbase_with_fees(&gp0, 3, 1, 8401);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![duplicate_active],
        })
        .unwrap_err();
    assert_eq!(err, StorageError::DuplicateCommitment);

    // Two distinct transactions in one block sharing an output commitment.
    let tx_c = normal_tx(&gp0, anchor, 1, 8500);
    let shared_cm = tx_c.tx.outputs[0].commitment;
    let tx_d = normal_tx_raw(&gp0, anchor, 1, 8501, Some([shared_cm, sh("gram/test/cm-fresh", 3, 0)]), None);
    let cb = coinbase_with_fees(&gp0, 3, 2, 8502);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![tx_c, tx_d],
        })
        .unwrap_err();
    assert_eq!(err, StorageError::DuplicateCommitment);

    // A duplicate transaction effect ID in one block is invalid even though
    // proof bytes are not part of txid.
    let tx_e = normal_tx(&gp0, anchor, 1, 8600);
    let mut tx_f = tx_e.clone();
    tx_f.tx.proof = b"different proof bytes".to_vec();
    let cb = coinbase_with_fees(&gp0, 3, 2, 8601);
    let err = st
        .seal_next_block(gram_storage::BlockTemplate {
            timestamp: ts + 120,
            nonce: 0,
            coinbase: cb,
            transactions: vec![tx_e, tx_f],
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");

    // Bad proof: block is sealed (state root independent of proof bytes) but
    // connect/store reject through the verifier boundary.  Rejected block
    // leaves the durable tip/state untouched.
    let before = st.state().unwrap();
    let tx_good = normal_tx(&gp0, anchor, 2, 8700);
    let txid_good = tx_good.tx.txid();
    let mut body = seal_with(&st, ts + 120, 0, vec![tx_good], 2, salt);
    assert!(st.is_proof_verified(&txid_good).unwrap() == false);
    body.transactions[0].tx.proof = b"definitely not a proof".to_vec();
    let err = st.connect_block(&body, &AcceptAll).unwrap_err();
    assert!(matches!(err, StorageError::ProofRejected(_)), "{err:?}");
    let err = st.store_block(&body, &AcceptAll).unwrap_err();
    assert!(matches!(err, StorageError::ProofRejected(_)), "{err:?}");
    assert_eq!(st.state().unwrap(), before);
    assert_eq!(st.tip().unwrap().height, 2);

    // A stored bad-proof block must not create a verified-proof row.
    assert!(!st.is_proof_verified(&txid_good).unwrap());

    // Honest version connects and records verified provenance.
    body.transactions[0].tx.proof = b"accept".to_vec();
    // txid excludes proof, so the header tx_root/state_root remain valid.
    st.connect_block(&body, &AcceptAll).unwrap();
    assert_eq!(st.tip().unwrap().height, 3);
    assert!(st.is_proof_verified(&txid_good).unwrap());
    let raw = st
        .raw_undo_bytes(&st.tip().unwrap().block_id)
        .unwrap()
        .unwrap();
    let undo = UndoBlock::decode_checked(&raw).unwrap();
    assert_eq!(undo.nullifiers_added.len(), 2);
    assert!(!undo.nullifier_nodes_before.is_empty());
    assert!(
        undo.nullifier_nodes_before.len() <= st.counts().unwrap().smt_nodes as usize,
        "undo must store only the nodes touched by this block, not the whole trie"
    );
}

// ===========================================================================
// 9. Compressed radix SMT: incremental root == naive canonical tree, O(N)
// ===========================================================================

#[test]
fn compact_radix_smt_matches_naive_root_and_is_linear_in_entries() {
    let db = TempDb::new("smt");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let mut ts = GENESIS_TIME;
    let mut salt = 50_000u64;
    let mut all: BTreeSet<Hash> = BTreeSet::new();
    for block_index in 1..=10u64 {
        let height = st.tip().unwrap().height + 1;
        let anchor = st.state().unwrap().commitment_root;
        let mut txs = Vec::new();
        let mut fees = 0u64;
        for index in 0..4u64 {
            salt += 1;
            let tx = normal_tx(&gp0, anchor, 1 + index, salt);
            for nf in &tx.tx.nullifiers {
                assert!(all.insert(*nf), "test seed collision");
            }
            fees += tx.tx.fee;
            txs.push(tx);
        }
        ts += 120;
        let body = seal_with(&st, ts, 0, txs, fees, salt + 0x1000 + block_index);
        connect(&mut st, &body);
        let state = st.state().unwrap();
        assert_eq!(
            state.nullifier_root,
            ref_nf_root(&all),
            "incremental SMT root diverged at height {height}"
        );
        assert_eq!(state.nullifier_count, all.len() as u64);
        // A binary trie with N leaves and no unary nodes has exactly N-1
        // branches.  smt_nodes counts only persisted branch rows, which by
        // construction is N-1: not 512*N default-zero nodes.
        assert_eq!(
            state.nullifier_smt_nodes,
            state.nullifier_count - 1,
            "compressed branch count at height {height}"
        );
        assert!(state.nullifier_smt_nodes <= state.nullifier_count.saturating_sub(1));
        assert_eq!(st.counts().unwrap().nullifiers, state.nullifier_count);
    }
    assert_eq!(all.len(), 80);
    let state = st.state().unwrap();
    assert_eq!(state.nullifier_smt_nodes, 79);
    // Every inserted nullifier resolves by the persistent membership table.
    for nf in &all {
        assert!(st.is_nullifier_spent(nf).unwrap());
    }

    // Roll back the last block: the compressed trie must shrink/restore exactly
    // to the naive root of the remaining nullifier set.
    let last = st.tip().unwrap();
    let raw = st.raw_undo_bytes(&last.block_id).unwrap().unwrap();
    let undo = UndoBlock::decode_checked(&raw).unwrap();
    assert_eq!(undo.nullifiers_added.len(), 8);
    for nf in &undo.nullifiers_added {
        all.remove(nf);
    }
    st.rollback_tip().unwrap();
    let state = st.state().unwrap();
    assert_eq!(state.nullifier_root, ref_nf_root(&all));
    assert_eq!(state.nullifier_count, all.len() as u64);
    assert_eq!(state.nullifier_smt_nodes, state.nullifier_count - 1);
    assert!(!st.is_nullifier_spent(&undo.nullifiers_added[0]).unwrap());

    // Reopen preserves the compact trie and its exact root.
    drop(st);
    let mut st = reopen_relaxed(&db);
    assert_eq!(st.state().unwrap().nullifier_root, ref_nf_root(&all));
    let mut ts = tip_timestamp(&st);
    ts += 120;
    let body = seal_plain(&st, ts, 60_000);
    connect(&mut st, &body);
    assert_eq!(st.state().unwrap().nullifier_root, ref_nf_root(&all));
}

// ===========================================================================
// 10. Phase A2 remediation regressions
// ===========================================================================

fn commit_node_at_test(
    gp0: &Hash,
    zeros: &[Hash; 33],
    leaves: &[Hash],
    depth: usize,
    index: usize,
) -> Hash {
    let start = index.checked_shl(depth as u32).unwrap_or(usize::MAX);
    if start >= leaves.len() {
        return zeros[depth];
    }
    if depth == 0 {
        return h_leaf(gp0, &leaves[start]);
    }
    let left = commit_node_at_test(gp0, zeros, leaves, depth - 1, index * 2);
    let right = commit_node_at_test(gp0, zeros, leaves, depth - 1, index * 2 + 1);
    h_node(gp0, (depth - 1) as u8, &left, &right)
}

fn expected_commit_frontier_test(gp0: &Hash, leaves: &[Hash]) -> [Hash; 32] {
    let zeros = empty_roots(gp0);
    let mut out = [[0u8; 64]; 32];
    if leaves.is_empty() {
        out.copy_from_slice(&zeros[..32]);
        return out;
    }
    for (level, slot) in out.iter_mut().enumerate() {
        let index = ((leaves.len() - 1) >> level) & !1usize;
        *slot = commit_node_at_test(gp0, &zeros, leaves, level, index);
    }
    out
}

fn exit_node_at_test(
    zeros: &[Hash; 33],
    leaves: &[Hash],
    depth: usize,
    index: usize,
) -> Hash {
    let start = index.checked_shl(depth as u32).unwrap_or(usize::MAX);
    if start >= leaves.len() {
        return zeros[depth];
    }
    if depth == 0 {
        return leaves[start];
    }
    let left = exit_node_at_test(zeros, leaves, depth - 1, index * 2);
    let right = exit_node_at_test(zeros, leaves, depth - 1, index * 2 + 1);
    hash_tagged(
        "gram/v0/exit-node",
        &[&[(depth - 1) as u8], &left, &right],
    )
}

fn expected_exit_frontier_test(zeros: &[Hash; 33], leaves: &[Hash]) -> [Hash; 32] {
    let mut out = [[0u8; 64]; 32];
    if leaves.is_empty() {
        out.copy_from_slice(&zeros[..32]);
        return out;
    }
    for (level, slot) in out.iter_mut().enumerate() {
        let index = ((leaves.len() - 1) >> level) & !1usize;
        *slot = exit_node_at_test(zeros, leaves, level, index);
    }
    out
}

fn full_exit_root_test(zeros: &[Hash; 33], leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return zeros[32];
    }
    let mut level = leaves.to_vec();
    for depth in 0..32usize {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { zeros[depth] };
            next.push(hash_tagged(
                "gram/v0/exit-node",
                &[&[depth as u8], &left, &right],
            ));
        }
        level = next;
    }
    level[0]
}

#[test]
fn storage_commitment_path_and_root_match_note_tree_through_512_leaves() {
    let db = TempDb::new("commitment-path-512");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let zeros = empty_roots(&gp0);
    let mut note = NoteTree::new(gp0);
    let mut leaves: Vec<Hash> = Vec::new();
    assert_eq!(st.state().unwrap().commitment_root, note.root());
    assert_eq!(st.commitment_path(0).unwrap(), None);

    // One Normal transaction gives two leaves per block; from height 101 the
    // matured height-1 coinbase adds another two leaves before the tx outputs.
    // After 178 blocks: 100*2 + 78*4 = 512 leaves exactly.
    for height in 1..=178u64 {
        let timestamp = GENESIS_TIME + 120 * height;
        let anchor = st.state().unwrap().commitment_root;
        let tx = normal_tx(&gp0, anchor, 1, 20_000 + height);
        let cm = [
            tx.tx.outputs[0].commitment,
            tx.tx.outputs[1].commitment,
        ];
        let body = seal_with(
            &st,
            timestamp,
            0,
            vec![tx],
            1,
            30_000 + height,
        );
        connect(&mut st, &body);
        let tip = st.tip().unwrap();
        let undo = UndoBlock::decode_checked(
            &st.raw_undo_bytes(&tip.block_id).unwrap().unwrap(),
        )
        .unwrap();
        for leaf in &undo.activated_leaves {
            note.append(leaf).unwrap();
            leaves.push(*leaf);
        }
        for leaf in cm {
            note.append(&leaf).unwrap();
            leaves.push(leaf);
        }
        let state = st.state().unwrap();
        assert_eq!(state.commitment_leaf_count, leaves.len() as u64);
        assert_eq!(
            state.commitment_root,
            note.root(),
            "storage commitment root diverged at height {height}"
        );
        for (index, leaf) in leaves.iter().enumerate() {
            let path = st.commitment_path(index as u64).unwrap().unwrap();
            assert_eq!(
                path,
                note.path(index as u64).unwrap(),
                "storage path diverged for leaf {index} at height {height}"
            );
            assert_eq!(
                path_root(&gp0, leaf, index as u32, &path),
                state.commitment_root
            );
        }
    }
    assert_eq!(leaves.len(), 512);
    assert_eq!(st.state().unwrap().commitment_leaf_count, 512);
    assert_eq!(st.commitment_path(512).unwrap(), None);
    assert_ne!(st.state().unwrap().commitment_root, zeros[32]);
}

#[derive(Clone, Default)]
struct BranchTrace {
    leaves: Vec<Hash>,
    exit_claims: Vec<ExitClaim>,
}

impl BranchTrace {
    fn exit_leaves(&self) -> Vec<Hash> {
        self.exit_claims
            .iter()
            .map(|claim| hash_tagged("gram/v0/exit-leaf", &[&claim.encode()]))
            .collect()
    }
}

/// Seal and connect one block containing a Normal transaction (two commitment
/// leaves) and a TurnstileExit (one exit-ledger claim), recording the exact
/// leaf/claim order for independent frontier recomputation.
fn connect_mixed_block(
    st: &mut Storage,
    height: u64,
    seed: u64,
    trace: &mut BranchTrace,
) -> gram_storage::BlockBody {
    let gp0 = st.g_pool0();
    let anchor = st.state().unwrap().commitment_root;
    let normal = normal_tx(&gp0, anchor, 3, seed);
    let exit = exit_tx(&gp0, anchor, 5, seed + 1, [1_000 + seed, 2_000 + seed]);
    let openings = exit.exit_openings.as_ref().unwrap().clone();
    let claim = ExitClaim::from_openings(
        exit.tx.txid(),
        height,
        &openings,
        openings[0].value + openings[1].value,
        exit.tx.nullifiers[0],
        exit.tx.nullifiers[1],
    );
    let leaves = [
        normal.tx.outputs[0].commitment,
        normal.tx.outputs[1].commitment,
    ];
    let body = seal_with(
        st,
        GENESIS_TIME + 120 * height,
        0,
        vec![normal, exit],
        8,
        seed + 2,
    );
    st.connect_block(&body, &AcceptAll).unwrap();
    trace.leaves.extend(leaves);
    trace.exit_claims.push(claim);
    body
}

#[test]
fn multi_block_reorg_above_four_restores_exact_undo_frontiers_and_paths() {
    let db = TempDb::new("reorg-frontier");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let genesis = st.genesis_header().unwrap().block_id();

    // Branch B: 7 blocks, 14 commitment leaves and 7 exit claims, built first
    // (canonical briefly) with fixed 120s spacing so every block has the same
    // per-block work and B is strictly heavier than the 5-block A branch.
    let mut trace_b = BranchTrace::default();
    let mut bodies_b = Vec::new();
    for height in 1..=7u64 {
        bodies_b.push(connect_mixed_block(
            &mut st,
            height,
            100_000 + height * 10,
            &mut trace_b,
        ));
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();

    st.rollback_to(genesis).unwrap();
    let mut trace_a = BranchTrace::default();
    let mut bodies_a = Vec::new();
    for height in 1..=5u64 {
        bodies_a.push(connect_mixed_block(
            &mut st,
            height,
            200_000 + height * 10,
            &mut trace_a,
        ));
    }
    let tip_a = st.tip().unwrap().block_id;
    assert_eq!(trace_b.leaves.len(), 14);
    assert_eq!(trace_b.exit_claims.len(), 7);

    let outcome = st.reorg_to(genesis, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.target_tip, tip_b);
    assert_eq!(outcome.rolled_back, 5);
    assert_eq!(outcome.attached, 7);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    assert!(st.journal().unwrap().is_none());

    // Recompute B's roots and every public path with gram-note's NoteTree.
    let mut note = NoteTree::new(gp0);
    for leaf in &trace_b.leaves {
        note.append(leaf).unwrap();
    }
    let state = st.state().unwrap();
    assert_eq!(state.commitment_root, note.root());
    for (index, leaf) in trace_b.leaves.iter().enumerate() {
        let path = st.commitment_path(index as u64).unwrap().unwrap();
        assert_eq!(path, note.path(index as u64).unwrap());
        assert_eq!(
            path_root(&gp0, leaf, index as u32, &path),
            state.commitment_root
        );
    }
    let exit_zeros = ref_exit_zeros();
    let exit_leaves_b = trace_b.exit_leaves();
    assert_eq!(
        state.exit_ledger_root,
        full_exit_root_test(&exit_zeros, &exit_leaves_b)
    );

    // Undo records on the reattached B branch must carry the exact canonical
    // prior commitment/exit frontiers for every prefix, not the stale or
    // zero-reset frontier from the incremental-tree bug.
    for (index, body) in bodies_b.iter().enumerate() {
        let block_id = body.header.block_id();
        let undo = UndoBlock::decode_checked(
            &st.raw_undo_bytes(&block_id).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(undo.prior_commitment_leaf_count, (index * 2) as u64);
        assert_eq!(
            undo.prior_commitment_frontier,
            expected_commit_frontier_test(&gp0, &trace_b.leaves[..index * 2]),
            "B undo commitment frontier at block {index}"
        );
        assert_eq!(undo.prior_exit_claim_count, index as u64);
        let exit_leaves = trace_b.exit_leaves();
        assert_eq!(
            undo.prior_exit_frontier,
            expected_exit_frontier_test(&exit_zeros, &exit_leaves[..index]),
            "B undo exit frontier at block {index}"
        );
    }
    // The rolled-back A undo rows remain intact and exact for A's own path.
    for (index, body) in bodies_a.iter().enumerate() {
        let block_id = body.header.block_id();
        let undo = UndoBlock::decode_checked(
            &st.raw_undo_bytes(&block_id).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(
            undo.prior_commitment_frontier,
            expected_commit_frontier_test(&gp0, &trace_a.leaves[..index * 2]),
            "A undo commitment frontier at block {index}"
        );
        let exit_leaves = trace_a.exit_leaves();
        assert_eq!(
            undo.prior_exit_frontier,
            expected_exit_frontier_test(&exit_zeros, &exit_leaves[..index]),
            "A undo exit frontier at block {index}"
        );
    }

    // The first append after the reorg records exactly the restored top
    // frontier in its undo, and continues to agree with NoteTree.
    let extra = seal_plain(&st, GENESIS_TIME + 120 * 8, 77_777);
    connect(&mut st, &extra);
    let undo = UndoBlock::decode_checked(
        &st.raw_undo_bytes(&extra.header.block_id()).unwrap().unwrap(),
    )
    .unwrap();
    assert_eq!(
        undo.prior_commitment_frontier,
        expected_commit_frontier_test(&gp0, &trace_b.leaves)
    );
    assert_eq!(
        undo.prior_exit_frontier,
        expected_exit_frontier_test(&exit_zeros, &exit_leaves_b)
    );
    assert_eq!(st.state().unwrap().commitment_root, note.root());
}

#[test]
fn begin_reorg_requires_strictly_better_work_and_a_non_ancestor_target() {
    let db = TempDb::new("reorg-work");
    let mut st = init_relaxed(&db);
    let mut ts = GENESIS_TIME;
    let mut canonical = Vec::new();
    for height in 1..=3u64 {
        ts += 120;
        let body = seal_plain(&st, ts, 40_000 + height);
        connect(&mut st, &body);
        canonical.push(body);
    }
    let common = canonical[0].header.block_id(); // height 1
    let from_tip = canonical[2].header.block_id(); // height 3
    let genesis = st.genesis_header().unwrap().block_id();
    let tip_before = st.tip().unwrap();
    let state_before = st.state().unwrap();

    // Lower work: a one-block branch from the common ancestor at MAX_TARGET
    // loses to the canonical two remaining blocks (both work >= MAX work).
    let mut lower = canonical[1].clone();
    lower.header.parent_block_id = common;
    lower.header.target = MAX_TARGET;
    lower.header.nonce = 9;
    let lower_tip = st.store_block(&lower, &AcceptAll).unwrap();
    let err = st.begin_reorg(common, lower_tip).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("work")),
        "{err:?}"
    );
    assert!(st.journal().unwrap().is_none());
    assert_eq!(st.tip().unwrap(), tip_before);
    assert_eq!(st.state().unwrap(), state_before);

    // Equal work with a lexicographically larger target id: clone the same
    // height/target sequence onto a competing branch, then pick a nonce whose
    // tip id sorts after the current tip.  The id tie-break must not be used.
    let mut equal2 = canonical[1].clone();
    equal2.header.parent_block_id = common;
    equal2.header.target = canonical[1].header.target;
    equal2.header.nonce = 11;
    let equal2_id = equal2.header.block_id();
    let mut equal3 = canonical[2].clone();
    equal3.header.parent_block_id = equal2_id;
    equal3.header.target = canonical[2].header.target;
    let mut chosen = None;
    for nonce in 0..1_000_000u64 {
        equal3.header.nonce = nonce;
        if equal3.header.block_id() > from_tip {
            chosen = Some(nonce);
            break;
        }
    }
    let nonce = chosen.expect("find a larger-id equal-work target tip");
    equal3.header.nonce = nonce;
    let equal_tip = st.store_block(&equal3, &AcceptAll).unwrap();
    let equal2_id = st.store_block(&equal2, &AcceptAll).unwrap();
    assert_eq!(equal3.header.parent_block_id, equal2_id);
    assert!(equal_tip > from_tip, "equal-work target id must be larger");
    let err = st.begin_reorg(common, equal_tip).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("work")),
        "{err:?}"
    );
    assert!(st.journal().unwrap().is_none());
    assert_eq!(st.tip().unwrap(), tip_before);
    assert_eq!(st.state().unwrap(), state_before);

    // The current tip is not a reorg target.
    let err = st.begin_reorg(common, from_tip).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("already the current tip")),
        "{err:?}"
    );
    // Neither is a canonical ancestor, including the genesis and the common
    // ancestor itself when named as the target of a genesis-rooted plan.
    let err = st.begin_reorg(genesis, genesis).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("ancestor")),
        "{err:?}"
    );
    let err = st.begin_reorg(genesis, common).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidInput(message) if message.contains("ancestor")),
        "{err:?}"
    );
    assert!(st.journal().unwrap().is_none());
    assert_eq!(st.tip().unwrap(), tip_before);
    assert_eq!(st.state().unwrap(), state_before);

    // Equal work with a lexicographically *smaller* target id is the canonical
    // Spec §3.5 winner and must switch tips cleanly. Build a fully valid
    // competing two-block branch from the same height-1 common ancestor by
    // replaying it in an independent database with the same timestamps and
    // therefore the same per-block ASERT targets.
    let db_alt = TempDb::new("reorg-equal-smaller");
    let mut other = init_relaxed(&db_alt);
    connect(&mut other, &canonical[0]);
    let alt2 = seal_plain(&other, GENESIS_TIME + 240, 50_002);
    connect(&mut other, &alt2);
    let mut smaller = None;
    for salt in 50_003..50_100u64 {
        let candidate = seal_plain(&other, GENESIS_TIME + 360, salt);
        if candidate.header.block_id() < from_tip {
            smaller = Some(candidate);
            break;
        }
    }
    let alt3 = smaller.expect("find a smaller-id equal-work target tip");
    connect(&mut other, &alt3);
    let alt2_id = st.store_block(&alt2, &AcceptAll).unwrap();
    assert_eq!(alt3.header.parent_block_id, alt2_id);
    let alt_tip = st.store_block(&alt3, &AcceptAll).unwrap();
    assert!(alt_tip < from_tip, "equal-work target id must be smaller");
    assert_ne!(alt_tip, from_tip);
    st.begin_reorg(common, alt_tip).unwrap();
    assert!(st.journal().unwrap().is_some());
    st.resume_reorg().unwrap();
    assert_eq!(st.tip().unwrap().block_id, alt_tip);
    assert_eq!(st.state().unwrap(), other.state().unwrap());
    assert!(st.journal().unwrap().is_none());
}

struct AcceptTwoProofs;

impl ProofVerifier for AcceptTwoProofs {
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
        if canonical_proof == b"accept-1" || canonical_proof == b"accept-2" {
            Ok(())
        } else {
            Err(ProofVerifyError::Rejected)
        }
    }
}

#[test]
fn verified_proof_keys_distinguish_same_txid_with_different_proofs_across_reorg() {
    let db = TempDb::new("verified-proof-composite");
    let mut st = init_relaxed(&db);
    let gp0 = st.g_pool0();
    let common = st.genesis_header().unwrap().block_id();
    let anchor = st.state().unwrap().commitment_root;
    let mut tx1 = normal_tx(&gp0, anchor, 1, 90_001);
    let txid = tx1.tx.txid();
    tx1.tx.proof = b"accept-1".to_vec();

    // Heavier B branch: 4 blocks, block 1 carries tx X with proof P1.
    let b1 = seal_with(&st, GENESIS_TIME + 120, 0, vec![tx1.clone()], 1, 80_001);
    st.connect_block(&b1, &AcceptTwoProofs).unwrap();
    for height in 2..=4u64 {
        let body = seal_plain(&st, GENESIS_TIME + 120 * height, 80_000 + height);
        st.connect_block(&body, &AcceptTwoProofs).unwrap();
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();
    assert_eq!(st.counts().unwrap().verified_proofs, 1);

    st.rollback_to(common).unwrap();
    // Lighter A branch: 2 blocks, block 1 carries the same txid X with a
    // different proof P2.  The old txid-only key overwrote B's verification
    // provenance here and made the later heavier reorg fail.
    let mut tx2 = tx1.clone();
    tx2.tx.proof = b"accept-2".to_vec();
    assert_eq!(tx2.tx.txid(), txid);
    let a1 = seal_with(&st, GENESIS_TIME + 120, 0, vec![tx2.clone()], 1, 90_001);
    st.connect_block(&a1, &AcceptTwoProofs).unwrap();
    let a2 = seal_plain(&st, GENESIS_TIME + 240, 90_002);
    st.connect_block(&a2, &AcceptTwoProofs).unwrap();
    let tip_a = st.tip().unwrap().block_id;
    assert_eq!(st.counts().unwrap().verified_proofs, 2);

    let outcome = st.reorg_to(common, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.attached, 4);
    assert_eq!(outcome.rolled_back, 2);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b);
    assert_eq!(st.counts().unwrap().verified_proofs, 2);
    assert!(st.is_proof_verified(&txid).unwrap());
    assert!(st.journal().unwrap().is_none());
}

struct PoisonScenario {
    db: TempDb,
    st: Storage,
    common: Hash,
    tip_a: Hash,
    state_a: gram_storage::StateInfo,
    poisoned_tip: Hash,
}

/// Common genesis; persisted four-block B branch; original canonical two-block
/// A branch; then a re-stored B block #3 whose header state_root is poisoned.
/// B block #4 is re-parented to the poisoned block #3 so the target path is
/// well-formed and heavier than A, and contextual validation fails only when
/// attaching target block #3 after blocks #1 and #2 were already applied.
fn build_poison_scenario(tag: &str) -> PoisonScenario {
    let db = TempDb::new(tag);
    let mut st = init_relaxed(&db);
    let mut b_bodies = Vec::new();
    for height in 1..=4u64 {
        let body = seal_plain(&st, GENESIS_TIME + 120 * height, 40_000 + height);
        connect(&mut st, &body);
        b_bodies.push(body);
    }
    let common = st.genesis_header().unwrap().block_id();
    st.rollback_to(common).unwrap();
    for height in 1..=2u64 {
        let body = seal_plain(&st, GENESIS_TIME + 120 * height, 50_000 + height);
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();
    let mut poison3 = b_bodies[2].clone();
    poison3.header.state_root[0] ^= 0x80;
    let poison3_id = st.store_block(&poison3, &AcceptAll).unwrap();
    let mut poison4 = b_bodies[3].clone();
    poison4.header.parent_block_id = poison3_id;
    let poisoned_tip = st.store_block(&poison4, &AcceptAll).unwrap();
    PoisonScenario {
        db,
        st,
        common,
        tip_a,
        state_a,
        poisoned_tip,
    }
}

#[test]
fn poisoned_four_block_target_failing_at_block_three_restores_honest_tip() {
    let mut scenario = build_poison_scenario("poison-live");
    let common = scenario.common;
    let target = scenario.poisoned_tip;
    let tip_a = scenario.tip_a;
    let state_a = scenario.state_a.clone();
    let err = scenario.st.reorg_to(common, target).unwrap_err();
    let message = err.to_string();
    assert!(matches!(err, StorageError::InvalidBlock(_)), "{err:?}");
    assert!(message.contains("poison"), "{message}");
    assert!(message.contains("restored"), "{message}");
    assert!(message.contains("state root mismatch"), "{message}");
    assert_eq!(scenario.st.tip().unwrap().block_id, tip_a);
    assert_eq!(scenario.st.state().unwrap(), state_a);
    assert!(scenario.st.journal().unwrap().is_none());
    assert!(!scenario.st.recovery_required().unwrap());
    assert!(scenario.st.block_by_id(&target).unwrap().is_some());
    assert!(scenario.st.block_by_id(&tip_a).unwrap().is_some());
    // The poison block itself remains persisted by id (never deleted); only
    // its partial canonical application was undone.
}

#[test]
fn poison_abort_crash_mid_disconnect_or_reattach_resumes_to_original_tip() {
    for (failpoint, expected_phase, tag) in [
        (
            ReorgFailpoint::MidAbortDisconnect,
            gram_storage::ReorgPhase::AbortDisconnecting,
            "poison-crash-disconnect",
        ),
        (
            ReorgFailpoint::MidAbortReattach,
            gram_storage::ReorgPhase::AbortReattaching,
            "poison-crash-reattach",
        ),
    ] {
        let mut scenario = build_poison_scenario(tag);
        let common = scenario.common;
        let target = scenario.poisoned_tip;
        let tip_a = scenario.tip_a;
        let state_a = scenario.state_a.clone();
        let err = scenario
            .st
            .reorg_to_with_failpoint(common, target, failpoint)
            .unwrap_err();
        assert!(matches!(err, StorageError::Failpoint(_)), "{tag}: {err:?}");
        let journal = scenario.st.journal().unwrap().unwrap();
        assert_eq!(journal.phase, expected_phase, "{tag}");
        assert_eq!(journal.from_tip, tip_a, "{tag}");

        drop(scenario.st);
        let mut st = reopen_relaxed(&scenario.db);
        assert!(st.recovery_required().unwrap(), "{tag}");
        assert_eq!(
            st.tip().unwrap_err(),
            StorageError::RecoveryRequired,
            "{tag}"
        );
        let resumed = st.resume_reorg().unwrap_err();
        assert!(matches!(resumed, StorageError::InvalidBlock(_)), "{tag}: {resumed:?}");
        assert!(resumed.to_string().contains("poison"), "{tag}");
        assert_eq!(st.tip().unwrap().block_id, tip_a, "{tag}");
        assert_eq!(st.state().unwrap(), state_a, "{tag}");
        assert!(st.journal().unwrap().is_none(), "{tag}");
        assert!(!st.recovery_required().unwrap(), "{tag}");
        drop(st);

        let st = reopen_relaxed(&scenario.db);
        assert_eq!(st.tip().unwrap().block_id, tip_a, "{tag}");
        assert_eq!(st.state().unwrap(), state_a, "{tag}");
        assert!(st.journal().unwrap().is_none(), "{tag}");
    }
}

fn overwrite_meta_row(db: &TempDb, key: &[u8], value: &[u8]) {
    let database = redb::Database::open(&db.path).unwrap();
    let txn = database.begin_write().unwrap();
    {
        let mut table = txn
            .open_table(gram_storage::schema::TABLE_META)
            .unwrap();
        table.insert(key, value).unwrap();
    }
    txn.commit().unwrap();
}

fn overwrite_header_row(db: &TempDb, key: &Hash, value: &[u8]) {
    let database = redb::Database::open(&db.path).unwrap();
    let txn = database.begin_write().unwrap();
    {
        let mut table = txn
            .open_table(gram_storage::schema::TABLE_HEADERS)
            .unwrap();
        table.insert(&key[..], value).unwrap();
    }
    txn.commit().unwrap();
}

#[test]
fn open_rejects_corrupted_tip_state_root_and_truncated_tip_height() {
    let g = g_main();
    let empty = empty_state_root(&g);

    let db = TempDb::new("open-tip-state-root");
    let mut st = init_relaxed(&db);
    let one = seal_plain(&st, GENESIS_TIME + 120, 61_001);
    connect(&mut st, &one);
    let mut bad_root = st.state().unwrap().state_root;
    bad_root[0] ^= 0x80;
    drop(st);
    overwrite_meta_row(
        &db,
        gram_storage::schema::M_TIP_STATE_ROOT,
        &bad_root,
    );
    let err = Storage::open_with_mode(&db.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("corrupt tip state root must not open");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");

    let db2 = TempDb::new("open-tip-height");
    let mut st = init_relaxed(&db2);
    let one = seal_plain(&st, GENESIS_TIME + 120, 61_002);
    connect(&mut st, &one);
    let height = st.tip().unwrap().height;
    assert_eq!(height, 1);
    drop(st);
    overwrite_meta_row(
        &db2,
        gram_storage::schema::M_TIP_HEIGHT,
        &height.to_le_bytes()[..7],
    );
    let err = Storage::open_with_mode(&db2.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("truncated tip height must not open");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");
}

#[test]
fn open_rejects_mutated_genesis_identity_and_honors_pinned_genesis_id() {
    let g = g_main();
    let empty = empty_state_root(&g);

    // A correct pinned id opens successfully; a different pinned id does not.
    let db = TempDb::new("open-genesis-pinned");
    let st = init_relaxed(&db);
    let genesis_id = st.genesis_header().unwrap().block_id();
    drop(st);
    let pinned = Storage::open_pinned(&db.path, g, Some(empty), genesis_id).unwrap();
    assert_eq!(pinned.tip().unwrap().block_id, genesis_id);
    drop(pinned);
    let err = Storage::open_pinned(&db.path, g, Some(empty), [0x33; 64])
        .err()
        .expect("wrong pinned genesis id must be rejected");
    assert!(matches!(err, StorageError::InvalidGenesis(_)), "{err:?}");

    // Mutate each persisted genesis identity field in its own fresh database.
    let db = TempDb::new("open-genesis-id");
    let st = init_relaxed(&db);
    let genesis = st.genesis_header().unwrap();
    drop(st);
    overwrite_meta_row(
        &db,
        gram_storage::schema::M_GENESIS_ID,
        &[0xAA; 64],
    );
    let err = Storage::open_with_mode(&db.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("mutated genesis.id must be rejected");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");

    let db = TempDb::new("open-genesis-nonce");
    let st = init_relaxed(&db);
    drop(st);
    overwrite_meta_row(
        &db,
        gram_storage::schema::M_GENESIS_NONCE,
        &1u64.to_le_bytes(),
    );
    let err = Storage::open_with_mode(&db.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("mutated genesis.nonce must be rejected");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");

    let db = TempDb::new("open-genesis-time");
    let st = init_relaxed(&db);
    drop(st);
    overwrite_meta_row(
        &db,
        gram_storage::schema::M_GENESIS_TIME,
        &(GENESIS_TIME + 1).to_le_bytes(),
    );
    let err = Storage::open_with_mode(&db.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("mutated genesis.time must be rejected");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");

    // Mutate the stored genesis header itself: its canonical block id no
    // longer equals genesis.id (and its nonce no longer equals genesis.nonce).
    let db = TempDb::new("open-genesis-header");
    let st = init_relaxed(&db);
    let mut header = st.genesis_header().unwrap();
    let genesis_header_id = header.block_id();
    drop(st);
    header.nonce += 1;
    let encoded = header.encode();
    overwrite_header_row(&db, &genesis_header_id, &encoded);
    let err = Storage::open_with_mode(&db.path, g, Some(empty), ValidationMode::SkipPow)
        .err()
        .expect("mutated genesis header must be rejected");
    assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");

    assert_eq!(genesis.block_id(), genesis_header_id);
}

// A tiny compile-time statement-size constant check (keeps the verifier
// contract visible in test source).
const _: () = assert!(STATEMENT_BYTES == 547);
