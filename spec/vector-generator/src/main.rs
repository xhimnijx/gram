use std::fs;
use std::path::Path;

use gram_note::{derive_address, h_ek, note_commitment, nullifier, NoteTree};
use gram_state::{GenesisAllocation, GenesisConfig, State};
use gram_tx::{h_ct, Ciphertext, ProofVerifier, ProofVerifyError, Transaction, TxOutput};
use gram_types::{
    hash_tagged, Hash, CIPHERTEXT_LEN, MAX_FEE, ML_DSA_87_PUBLIC_KEY_LEN, PROTOCOL_VERSION,
    STATEMENT_DOMAIN,
};
use serde_json::{json, Value};

const VECTOR_DOMAIN: &str = "gram/phase2/public-vector";

fn h(label: &str, index: u64) -> Hash {
    hash_tagged(VECTOR_DOMAIN, &[label.as_bytes(), &index.to_le_bytes()])
}

fn seed(label: &str, index: u64) -> [u8; 32] {
    h(label, index)[..32].try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn ciphertext(label: &str) -> Ciphertext {
    let mut bytes = [0u8; CIPHERTEXT_LEN];
    for (block, chunk) in bytes.chunks_mut(64).enumerate() {
        let digest = h(&format!("{label}-ct-block"), block as u64);
        let take = chunk.len().min(64);
        chunk[..take].copy_from_slice(&digest[..take]);
    }
    Ciphertext(bytes)
}

struct Input {
    value: u64,
    sk: [u8; 32],
    nk: [u8; 32],
    ek_label: String,
    ek_raw: String,
    hek: Hash,
    address: Hash,
    rho: [u8; 32],
    rcm: [u8; 32],
    commitment: Hash,
    nf: Hash,
    index: u32,
}

fn config() -> GenesisConfig {
    GenesisConfig {
        protocol_version: PROTOCOL_VERSION,
        network_label: b"gram-phase2-public".to_vec(),
        genesis_validator_pubkeys: (0u8..4)
            .map(|i| [0x20 + i; ML_DSA_87_PUBLIC_KEY_LEN])
            .collect(),
        genesis_nonce: 0x0123_4567_89ab_cdef,
    }
}

fn make_input(g: &Hash, index: u8, value: u64) -> Input {
    let label = format!("input-{index}");
    let sk = seed(&format!("{label}-sk"), 0);
    let nk = seed(&format!("{label}-nk"), 0);
    let ek_label = format!("{label}-ek");
    let ek_raw = format!("public-{ek_label}");
    let hek = h_ek(g, ek_raw.as_bytes());
    let address = derive_address(g, &sk, &nk, &hek);
    let rho = seed(&format!("{label}-rho"), 0);
    let rcm = seed(&format!("{label}-rcm"), 0);
    let commitment = note_commitment(g, 0, 0, value, &address, &rho, &rcm);
    let nf = nullifier(g, &nk, &commitment);
    Input {
        value,
        sk,
        nk,
        ek_label,
        ek_raw,
        hek,
        address,
        rho,
        rcm,
        commitment,
        nf,
        index: index as u32,
    }
}

#[derive(Debug)]
struct Output {
    value: u64,
    commitment: Hash,
    address: Hash,
    rho: [u8; 32],
    rcm: [u8; 32],
    ciphertext: Ciphertext,
}

fn tx(anchor: Hash, fee: u64, valid_until: u64, inputs: &[Input; 2], outputs: &[Output; 2], proof: Vec<u8>) -> Transaction {
    Transaction {
        version: 0,
        chain_id: config().chain_id(),
        anchor_root: anchor,
        valid_until,
        fee,
        nullifiers: [inputs[0].nf, inputs[1].nf],
        outputs: [
            TxOutput {
                commitment: outputs[0].commitment,
                ciphertext: outputs[0].ciphertext.clone(),
            },
            TxOutput {
                commitment: outputs[1].commitment,
                ciphertext: outputs[1].ciphertext.clone(),
            },
        ],
        proof,
    }
}

struct AcceptAll;

impl ProofVerifier for AcceptAll {
    fn verify(&self, statement: &[u8], _proof: &[u8]) -> Result<(), ProofVerifyError> {
        if statement.len() != 547 {
            return Err(ProofVerifyError::InvalidStatementLength {
                actual: statement.len(),
            });
        }
        Ok(())
    }
}

fn main() {
    let cfg = config();
    let g = cfg.chain_id();
    let inputs = [make_input(&g, 0, 100), make_input(&g, 1, 40)];
    let allocations: Vec<GenesisAllocation> = inputs
        .iter()
        .map(|i| GenesisAllocation {
            commitment: i.commitment,
            value: i.value,
        })
        .collect();
    let mut genesis_state = State::genesis(&cfg, &allocations).unwrap();
    let mut tree = NoteTree::new(g);
    let _ = tree.append(&inputs[0].commitment).unwrap();
    let (_, anchor) = tree.append(&inputs[1].commitment).unwrap();
    assert_eq!(anchor, genesis_state.note_root());

    let mut outputs = Vec::new();
    let output_values = [60u64, 35u64];
    for (j, value) in output_values.iter().enumerate() {
        let label = format!("output-{j}");
        let sk = seed(&format!("{label}-sk"), 0);
        let nk = seed(&format!("{label}-nk"), 0);
        let hek = h_ek(&g, format!("public-{label}-ek").as_bytes());
        let address = derive_address(&g, &sk, &nk, &hek);
        let rho = seed(&format!("{label}-rho"), 0);
        let rcm = seed(&format!("{label}-rcm"), 0);
        let commitment = note_commitment(&g, 0, 0, *value, &address, &rho, &rcm);
        let ct = ciphertext(&label);
        outputs.push(Output {
            value: *value,
            commitment,
            address,
            rho,
            rcm,
            ciphertext: ct,
        });
    }
    let outputs: [Output; 2] = outputs.try_into().expect("exactly two outputs");
    let proof = b"phase2-public-vector-proof-not-a-real-proof".to_vec();
    let tx = tx(anchor, 5, 10, &inputs, &outputs, proof);
    let statement = tx.statement();
    let txid = tx.txid();
    let tx_bytes = tx.encode();

    let initial_root = genesis_state.state_root();
    let effect = genesis_state.apply_block(1, &[tx.clone()], &AcceptAll).unwrap();
    let final_root = genesis_state.state_root();

    let inputs_json: Vec<Value> = inputs
        .iter()
        .map(|i| {
            json!({
                "value": i.value,
                "sk_spend": hex(&i.sk),
                "nk": hex(&i.nk),
                "ek_label": i.ek_label,
                "ek_raw": hex(i.ek_raw.as_bytes()),
                "h_ek": hex(&i.hek),
                "address": hex(&i.address),
                "rho": hex(&i.rho),
                "rcm": hex(&i.rcm),
                "commitment": hex(&i.commitment),
                "nullifier": hex(&i.nf),
                "index": i.index,
                "path": tree.path(i.index as u64).unwrap().iter().map(|p| hex(p)).collect::<Vec<_>>()
            })
        })
        .collect();
    let outputs_json: Vec<Value> = outputs
        .iter()
        .enumerate()
        .map(|(j, output)| {
            json!({
                "value": output.value,
                "commitment": hex(&output.commitment),
                "address": hex(&output.address),
                "rho": hex(&output.rho),
                "rcm": hex(&output.rcm),
                "ciphertext": hex(&output.ciphertext.0),
                "ciphertext_hash": hex(&h_ct(&g, j as u8, &output.ciphertext.0))
            })
        })
        .collect();

    let mut property = Vec::new();
    for i in 0u64..16 {
        let value = 1 + (h("property-value", i)[0] as u64 % 1_000_000);
        let sk = seed("property-sk", i);
        let nk = seed("property-nk", i);
        let hek = h_ek(&g, format!("property-ek-{i}").as_bytes());
        let address = derive_address(&g, &sk, &nk, &hek);
        let rho = seed("property-rho", i);
        let rcm = seed("property-rcm", i);
        let commitment = note_commitment(&g, 0, 0, value, &address, &rho, &rcm);
        let nf = nullifier(&g, &nk, &commitment);
        property.push(json!({
            "value": value,
            "sk_spend": hex(&sk),
            "nk": hex(&nk),
            "ek_label": format!("property-ek-{i}"),
            "ek_raw": hex(format!("property-ek-{i}").as_bytes()),
            "h_ek": hex(&hek),
            "address": hex(&address),
            "rho": hex(&rho),
            "rcm": hex(&rcm),
            "commitment": hex(&commitment),
            "nullifier": hex(&nf)
        }));
    }

    let mut neg = Vec::new();
    let mut fee_zero = tx.clone();
    fee_zero.fee = 0;
    neg.push(json!({"name": "fee_zero", "kind": "tx", "tx_hex": hex(&fee_zero.encode()), "expected": "InvalidFee"}));
    let mut fee_high = tx.clone();
    fee_high.fee = MAX_FEE + 1;
    neg.push(json!({"name": "fee_above_max", "kind": "tx", "tx_hex": hex(&fee_high.encode()), "expected": "InvalidFee"}));
    let mut dup_nf = tx.clone();
    dup_nf.nullifiers[1] = dup_nf.nullifiers[0];
    neg.push(json!({"name": "duplicate_nullifier_same_tx", "kind": "tx", "tx_hex": hex(&dup_nf.encode()), "expected": "DuplicateNullifier"}));
    let mut dup_c = tx.clone();
    dup_c.outputs[1].commitment = dup_c.outputs[0].commitment;
    neg.push(json!({"name": "duplicate_commitment_same_tx", "kind": "tx", "tx_hex": hex(&dup_c.encode()), "expected": "DuplicateCommitment"}));
    let mut expired = tx.clone();
    expired.valid_until = 0;
    neg.push(json!({"name": "expired_block1", "kind": "block", "block_height": 1, "tx_hexs": [hex(&expired.encode())], "expected": "Expired"}));
    let mut bad_anchor = tx.clone();
    bad_anchor.anchor_root = [0u8; 64];
    neg.push(json!({"name": "bad_anchor", "kind": "block", "block_height": 1, "tx_hexs": [hex(&bad_anchor.encode())], "expected": "BadAnchor"}));
    let mut wrong_chain = tx.clone();
    wrong_chain.chain_id = [0u8; 64];
    neg.push(json!({"name": "wrong_chain", "kind": "block", "block_height": 1, "tx_hexs": [hex(&wrong_chain.encode())], "expected": "WrongChain"}));
    let mut second = tx.clone();
    second.nullifiers[0] = tx.nullifiers[0];
    second.nullifiers[1] = h("second-nf", 1);
    second.outputs = [
        TxOutput {
            commitment: h("second-output", 0),
            ciphertext: ciphertext("second-output-0"),
        },
        TxOutput {
            commitment: h("second-output", 1),
            ciphertext: ciphertext("second-output-1"),
        },
    ];
    neg.push(json!({"name": "duplicate_nullifier_across_block", "kind": "block", "block_height": 1, "tx_hexs": [hex(&tx.encode()), hex(&second.encode())], "expected": "DuplicateNullifier"}));

    let vector = json!({
        "schema": "gram-phase2-vectors-v1",
        "note_on_proof": "The proof byte string is opaque deterministic test data. State vectors use a test-only AcceptAll verifier and are not proof validation evidence.",
        "config": {
            "protocol_version": cfg.protocol_version,
            "network_label": hex(&cfg.network_label),
            "validator_pubkeys": cfg.genesis_validator_pubkeys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "genesis_nonce": cfg.genesis_nonce
        },
        "g": hex(&g),
        "allocations": allocations.iter().map(|a| json!({"commitment": hex(&a.commitment), "value": a.value})).collect::<Vec<_>>(),
        "inputs": inputs_json,
        "anchor": hex(&anchor),
        "outputs": outputs_json,
        "transaction": {
            "version": tx.version,
            "chain_id": hex(&tx.chain_id),
            "anchor_root": hex(&tx.anchor_root),
            "valid_until": tx.valid_until,
            "fee": tx.fee,
            "nullifiers": tx.nullifiers.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            "proof": hex(&tx.proof),
            "txid": hex(&txid),
            "statement": hex(&statement),
            "encoded": hex(&tx_bytes)
        },
        "state": {
            "genesis_note_root": hex(&anchor),
            "genesis_state_root": hex(&initial_root),
            "genesis_supply": 140,
            "after_block": {
                "height": effect.height,
                "note_root": hex(&effect.root),
                "state_root": hex(&final_root),
                "burned": effect.burned_after,
                "unspent": effect.unspent_after,
                "spent_count": genesis_state.spent_count(),
                "commitment_count": genesis_state.commitment_count()
            }
        },
        "property_notes": property,
        "negative_vectors": neg,
        "constants": {
            "statement_domain": String::from_utf8(STATEMENT_DOMAIN.to_vec()).unwrap(),
            "statement_len": 547,
            "max_fee": MAX_FEE
        }
    });
    let path = Path::new("spec/vectors/phase2_vectors.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_vec_pretty(&vector).unwrap()).unwrap();
    println!("wrote {} bytes", fs::metadata(path).unwrap().len());
}
