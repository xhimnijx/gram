use std::env;
use std::fs;
use std::time::Instant;

use gram_phase1_methods::{GRAM_PHASE1_GUEST_ELF, GRAM_PHASE1_GUEST_ID};
use gram_phase1_relation::{
    check_node_uniqueness, derive_address, empty_roots, encode, evaluate_witness, h_ek, h_leaf,
    note_commitment, path_root, InputWitness, OutputWitness, RelationError, Witness, CT_LEN,
    DEPTH, STATEMENT_TAG,
};
use risc0_zkvm::{
    default_executor, default_prover, Digest, ExecutorEnv, InnerReceipt, ProverOpts, Receipt,
};
use gram_zk_verifier::{
    expected_claim_digest, verify_canonical, CanonicalProof, MerkleProof as CanonicalMerkleProof,
};
use serde::Serialize;
use sha2::{Digest as Sha2Digest, Sha512};

fn transcript(label: &[u8], counter: u64) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(b"gram/phase1/v3/public-test-vector");
    h.update([0u8]);
    h.update(label);
    h.update(counter.to_le_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn bytes64(label: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"gram/phase1/v3/public-test-vector");
    h.update([0u8]);
    h.update(label);
    let digest = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

fn test_chain_id() -> [u8; 64] {
    let keys = [[0x31u8; 2592]; 4];
    gram_types::derive_chain_id(0, b"gram-phase4-visibility", &keys, 0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scenario {
    Real,
    Dummy,
}

fn build_witness(scenario: Scenario) -> Witness {
    let scenario_label = match scenario {
        Scenario::Real => "real",
        Scenario::Dummy => "dummy",
    };
    let g = test_chain_id();
    let empty = empty_roots(&g);
    let (values_in, values_out, fee) = match scenario {
        Scenario::Real => ([100u64, 40u64], [90u64, 45u64], 5u64),
        Scenario::Dummy => ([100u64, 0u64], [70u64, 25u64], 5u64),
    };

    let mut inputs = [InputWitness {
        value: 0,
        sk_spend: [0; 32],
        nk: [0; 32],
        h_ek: [0; 64],
        rho: [0; 32],
        rcm: [0; 32],
        index: 0,
        path: [[0; 64]; DEPTH],
    }; 2];

    let mut real_commitments: Vec<[u8; 64]> = Vec::new();
    for i in 0..2 {
        let mak = format!("{scenario_label}-input-{i}-sk");
        let mnk = format!("{scenario_label}-input-{i}-nk");
        let mek = format!("{scenario_label}-input-{i}-ek");
        let sk = transcript(mak.as_bytes(), 0);
        let nk = transcript(mnk.as_bytes(), 0);
        let hek = h_ek(&g, &transcript(mek.as_bytes(), 0));
        let rho = transcript(format!("{scenario_label}-input-{i}-rho").as_bytes(), 0);
        let rcm = transcript(format!("{scenario_label}-input-{i}-rcm").as_bytes(), 0);
        let address = derive_address(&g, &sk, &nk, &hek);
        let c = note_commitment(&g, 0, 0, values_in[i], &address, &rho, &rcm);
        inputs[i] = InputWitness {
            value: values_in[i],
            sk_spend: sk,
            nk,
            h_ek: hek,
            rho,
            rcm,
            index: i as u32,
            path: [[0; 64]; DEPTH],
        };
        if !(scenario == Scenario::Dummy && i == 1) {
            real_commitments.push(c);
        } else {
            for (level, node) in inputs[i].path.iter_mut().enumerate() {
                *node = h_leaf(&g, &bytes64(format!("dummy-path-{level}").as_bytes()));
            }
        }
    }

    let (anchor, _root0) = match real_commitments.len() {
        1 => {
            let mut p0 = empty.clone();
            p0[0] = empty[0];
            let root = path_root(&g, &real_commitments[0], 0, &p0[..DEPTH].try_into().unwrap());
            for level in 0..DEPTH {
                inputs[0].path[level] = p0[level];
            }
            (root, root)
        }
        2 => {
            let mut p0 = empty.clone();
            let mut p1 = empty.clone();
            p0[0] = h_leaf(&g, &real_commitments[1]);
            p1[0] = h_leaf(&g, &real_commitments[0]);
            for level in 0..DEPTH {
                inputs[0].path[level] = p0[level];
                inputs[1].path[level] = p1[level];
            }
            let r0 = path_root(&g, &real_commitments[0], 0, &inputs[0].path);
            let r1 = path_root(&g, &real_commitments[1], 1, &inputs[1].path);
            assert_eq!(r0, r1);
            (r0, r0)
        }
        _ => panic!("test scenario needs at least one real input"),
    };
    let mut outputs = [OutputWitness {
        value: 0,
        address: [0; 64],
        rho: [0; 32],
        rcm: [0; 32],
    }; 2];
    for j in 0..2 {
        let sk = transcript(format!("{scenario_label}-output-{j}-sk").as_bytes(), 0);
        let nk = transcript(format!("{scenario_label}-output-{j}-nk").as_bytes(), 0);
        let hek = h_ek(&g, &transcript(format!("{scenario_label}-output-{j}-ek").as_bytes(), 0));
        let address = derive_address(&g, &sk, &nk, &hek);
        outputs[j] = OutputWitness {
            value: values_out[j],
            address,
            rho: transcript(format!("{scenario_label}-output-{j}-rho").as_bytes(), 0),
            rcm: transcript(format!("{scenario_label}-output-{j}-rcm").as_bytes(), 0),
        };
    }

    let mut ciphertexts = [[0u8; CT_LEN]; 2];
    for j in 0..2 {
        for (k, b) in ciphertexts[j].iter_mut().enumerate() {
            let digest = transcript(format!("ciphertext-{j}").as_bytes(), k as u64);
            *b = digest[0];
        }
    }

    Witness {
        g,
        anchor,
        valid_until: 1000,
        fee,
        inputs,
        outputs,
        ciphertexts,
    }
}

fn render_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

#[derive(Serialize)]
struct ProofReport {
    scenario: &'static str,
    prove_ms: u128,
    verify_us: u128,
    total_cycles: u64,
    user_cycles: u64,
    segments: usize,
    seal_bytes: usize,
    receipt_bincode_bytes: usize,
    journal_bytes: usize,
    journal_matches_expected: bool,
    verify_ok: bool,
}

fn verify_only_succinct(receipt: &Receipt, image_id: impl Into<Digest>) -> Result<(), String> {
    if !matches!(&receipt.inner, InnerReceipt::Succinct(_)) {
        return Err("Gram Phase 1 accepts only InnerReceipt::Succinct".to_string());
    }
    receipt
        .verify(image_id.into())
        .map_err(|error| format!("succinct receipt verify failed: {error}"))
}

fn prove_scenario(scenario: Scenario, hashfn: &str) -> Result<ProofReport, String> {
    let witness = build_witness(scenario);
    let expected = evaluate_witness(&witness).map_err(|e| format!("relation: {e:?}"))?;
    let wire = encode(&witness);
    let env = ExecutorEnv::builder()
        .write(&wire)
        .map_err(|e| format!("env write: {e}"))?
        .build()
        .map_err(|e| format!("env build: {e}"))?;
    let opts = ProverOpts::succinct().with_hashfn(hashfn.to_string());
    let started = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, GRAM_PHASE1_GUEST_ELF, &opts)
        .map_err(|e| format!("prove: {e:#}"))?;
    let prove_ms = started.elapsed().as_millis();
    let stats = info.stats;
    let receipt = info.receipt;
    let journal: Vec<u8> = receipt.journal.bytes.clone();
    let journal_matches_expected = journal == expected.statement;
    let started = Instant::now();
    let verify_result = verify_only_succinct(&receipt, GRAM_PHASE1_GUEST_ID);
    let verify_ok = verify_result.is_ok();
    let verify_us = started.elapsed().as_micros();
    let seal_bytes = receipt.seal_size();
    let bytes = bincode::serialize(&receipt).map_err(|e| format!("receipt serialize: {e}"))?;
    let receipt_bincode_bytes = bytes.len();

    fs::create_dir_all("artifacts").map_err(|e| format!("mkdir artifacts: {e}"))?;
    let name = match scenario {
        Scenario::Real => "real",
        Scenario::Dummy => "dummy",
    };
    fs::write(format!("artifacts/receipt-{name}.bin"), &bytes)
        .map_err(|e| format!("write receipt: {e}"))?;
    fs::write(format!("artifacts/journal-{name}.bin"), &journal)
        .map_err(|e| format!("write journal: {e}"))?;
    fs::write(format!("artifacts/statement-{name}.hex"), render_hex(&journal))
        .map_err(|e| format!("write statement: {e}"))?;
    fs::write(
        format!("artifacts/cycles-{name}.txt"),
        format!(
            "total_cycles={}\nuser_cycles={}\nsegments={}\nprove_ms={}\nverify_us={}\nseal_bytes={}\nreceipt_bytes={}\n",
            stats.total_cycles,
            stats.user_cycles,
            stats.segments,
            prove_ms,
            verify_us,
            seal_bytes,
            receipt_bincode_bytes
        ),
    )
    .map_err(|e| format!("write cycles: {e}"))?;
    // Receipt-to-canonical converter. This is in the isolated prover binary,
    // never in the node or consensus crates.
    let succinct = receipt
        .inner
        .succinct()
        .map_err(|e| format!("not succinct: {e}"))?;
    let canonical = CanonicalProof {
        seal: succinct.seal.clone().into_boxed_slice(),
        control_id: succinct.control_id,
        claim_digest: expected_claim_digest(GRAM_PHASE1_GUEST_ID, &expected.statement),
        control_inclusion_proof: CanonicalMerkleProof {
            index: succinct.control_inclusion_proof.index,
            digests: succinct.control_inclusion_proof.digests.clone(),
        },
    }
    .encode()
    .map_err(|e| format!("canonical encode: {e}"))?;
    if canonical.len() != 223_007 {
        return Err(format!("canonical proof length {}", canonical.len()));
    }
    verify_canonical(GRAM_PHASE1_GUEST_ID, &expected.statement, &canonical)
        .map_err(|e| format!("canonical verify: {e}"))?;
    fs::write(format!("artifacts/canonical-{name}.bin"), &canonical)
        .map_err(|e| format!("write canonical: {e}"))?;

    Ok(ProofReport {
        scenario: name,
        prove_ms,
        verify_us,
        total_cycles: stats.total_cycles,
        user_cycles: stats.user_cycles,
        segments: stats.segments,
        seal_bytes,
        receipt_bincode_bytes,
        journal_bytes: journal.len(),
        journal_matches_expected,
        verify_ok,
    })
}

fn run_selftest() -> Result<(), String> {
    let real = build_witness(Scenario::Real);
    let dummy = build_witness(Scenario::Dummy);
    let real_vec = evaluate_witness(&real).map_err(|e| format!("real relation: {e:?}"))?;
    let dummy_vec = evaluate_witness(&dummy).map_err(|e| format!("dummy relation: {e:?}"))?;
    assert!(real_vec.input_roots[0] == real.anchor);
    assert!(real_vec.input_roots[1] == real.anchor);
    assert!(dummy_vec.input_roots[0] == dummy.anchor);
    assert!(dummy_vec.input_roots[1] != dummy.anchor);
    check_node_uniqueness(&real_vec).unwrap();
    check_node_uniqueness(&dummy_vec).unwrap();
    let version_offset = STATEMENT_TAG.len() + 1 + 64;
    assert_eq!(real_vec.statement[version_offset], 0);
    let outputs_offset = version_offset + 1 + 64 + 8 + 8 + 128;
    assert_eq!(
        &real_vec.statement[outputs_offset..outputs_offset + 64],
        &real_vec.output_commitments[0]
    );
    assert_eq!(
        &real_vec.statement[outputs_offset + 64..outputs_offset + 128],
        &real_vec.ciphertext_hashes[0]
    );
    assert_eq!(real_vec.statement, evaluate_witness(&real).unwrap().statement);
    assert_eq!(dummy_vec.statement, evaluate_witness(&dummy).unwrap().statement);

    let mut bad = real.clone();
    bad.outputs[0].value += 1;
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::Conservation
    );
    let mut bad = dummy.clone();
    bad.inputs[1].value = 1;
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::DummyMembershipBypass
    );
    let mut bad = real.clone();
    bad.fee = 0;
    assert_eq!(evaluate_witness(&bad).unwrap_err(), RelationError::FeeRange);
    let mut bad = real.clone();
    bad.inputs[0].path[0][0] ^= 1;
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::DummyMembershipBypass
    );
    let mut bad = real.clone();
    bad.fee = (u32::MAX as u64) + 1;
    assert_eq!(evaluate_witness(&bad).unwrap_err(), RelationError::FeeRange);
    let mut bad = dummy.clone();
    bad.inputs[0].value = 0;
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::Conservation
    );
    let mut bad = real.clone();
    bad.inputs[1] = bad.inputs[0];
    bad.outputs[0].value = 160;
    bad.outputs[1].value = 35;
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::DuplicateNullifier
    );
    let mut bad = real.clone();
    bad.fee = 4;
    bad.outputs[0].value = 68;
    bad.outputs[1] = bad.outputs[0];
    assert_eq!(
        evaluate_witness(&bad).unwrap_err(),
        RelationError::DuplicateCommitment
    );

    fs::create_dir_all("artifacts").map_err(|e| format!("mkdir artifacts: {e}"))?;
    fs::write("artifacts/witness-real-public.bin", encode(&real))
        .map_err(|e| format!("write real witness: {e}"))?;
    fs::write("artifacts/witness-dummy-public.bin", encode(&dummy))
        .map_err(|e| format!("write dummy witness: {e}"))?;
    fs::write("artifacts/statement-real-public.bin", &real_vec.statement)
        .map_err(|e| format!("write real statement: {e}"))?;
    fs::write("artifacts/statement-dummy-public.bin", &dummy_vec.statement)
        .map_err(|e| format!("write dummy statement: {e}"))?;
    fs::write(
        "artifacts/selftest.txt",
        format!(
            "real_anchor={}\ndummy_anchor={}\nreal_nf0={}\nreal_nf1={}\ndummy_nf0={}\ndummy_nf1={}\nreal_C0={}\nreal_C1={}\nreal_OutC0={}\nreal_OutC1={}\nreal_cth0={}\nreal_cth1={}\nsize_real_wire={}\nsize_dummy_wire={}\nstatement_bytes={}\nNEGATIVES_OK\n",
            render_hex(&real.anchor),
            render_hex(&dummy.anchor),
            render_hex(&real_vec.nullifiers[0]),
            render_hex(&real_vec.nullifiers[1]),
            render_hex(&dummy_vec.nullifiers[0]),
            render_hex(&dummy_vec.nullifiers[1]),
            render_hex(&real_vec.input_commitments[0]),
            render_hex(&real_vec.input_commitments[1]),
            render_hex(&real_vec.output_commitments[0]),
            render_hex(&real_vec.output_commitments[1]),
            render_hex(&real_vec.ciphertext_hashes[0]),
            render_hex(&real_vec.ciphertext_hashes[1]),
            encode(&real).len(),
            encode(&dummy).len(),
            real_vec.statement.len(),
        ),
    )
    .map_err(|e| format!("write selftest: {e}"))?;
    println!("selftest=ok statement_bytes={} real_wire_bytes={} dummy_wire_bytes={}", real_vec.statement.len(), encode(&real).len(), encode(&dummy).len());
    Ok(())
}

fn run_cycles() -> Result<(), String> {
    let mut counts = Vec::new();
    let real = build_witness(Scenario::Real);
    let mixed_one = build_witness(Scenario::Dummy);
    let mut mixed_zero = mixed_one.clone();
    mixed_zero.inputs[1].index = 0;
    let mut mixed_alt = mixed_one.clone();
    mixed_alt.inputs[1].index = 0xAAAA_5555;
    for (name, witness) in [
        ("real_indices_0_1", real),
        ("mixed_indices_0_1", mixed_one),
        ("mixed_indices_0_0", mixed_zero),
        ("mixed_indices_0_AAAA5555", mixed_alt),
    ] {
        let expected = evaluate_witness(&witness).map_err(|e| format!("relation: {e:?}"))?;
        let wire = encode(&witness);
        let env = ExecutorEnv::builder()
            .write(&wire)
            .map_err(|e| format!("env write: {e}"))?
            .build()
            .map_err(|e| format!("env build: {e}"))?;
        let info = default_executor()
            .execute(env, GRAM_PHASE1_GUEST_ELF)
            .map_err(|e| format!("execute: {e:#}"))?;
        let journal: Vec<u8> = info.journal.bytes.clone();
        let cycles = info.cycles();
        counts.push((name, cycles));
        println!("scenario={name} guard_cycles={cycles} segments={} journal_matches={}", info.segments.len(), journal == expected.statement);
    }
    if counts.iter().any(|(_, cycles)| *cycles != counts[0].1) {
        return Err(format!(
            "varied-index RISC-V cycle counts differ: {counts:?}"
        ));
    }
    fs::create_dir_all("artifacts").map_err(|e| format!("mkdir artifacts: {e}"))?;
    fs::write(
        "artifacts/cycle-comparison.txt",
        format!(
            "{}\nequal=true\n",
            counts
                .iter()
                .map(|(name, cycles)| format!("{name}={cycles}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
    )
    .map_err(|e| format!("write cycle comparison: {e}"))?;
    println!("cycle_counts_equal=true");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("help");
    let result = match command {
        "selftest" => run_selftest().map(|_| ()),
        "cycles" => run_cycles(),
        "prove" => {
            let which = args.get(2).map(String::as_str).unwrap_or("real");
            let scenario = match which {
                "real" => Scenario::Real,
                "dummy" => Scenario::Dummy,
                _ => {
                    eprintln!("usage: gram-phase1 prove real|dummy");
                    std::process::exit(2);
                }
            };
            let hashfn = args.get(3).map(String::as_str).unwrap_or("poseidon2");
            prove_scenario(scenario, hashfn).and_then(|report| {
                let text = serde_json::to_string_pretty(&report).unwrap();
                fs::create_dir_all("artifacts").unwrap();
                fs::write(format!("artifacts/report-{}.json", report.scenario), &text).unwrap();
                println!("{text}");
                Ok(())
            })
        }
        "hashprobe" => {
            let which = args.get(2).map(String::as_str).unwrap_or("real");
            let scenario = if which == "dummy" { Scenario::Dummy } else { Scenario::Real };
            match prove_scenario(scenario, "sha-256") {
                Ok(report) => {
                    println!("sha256_prove_ok=true");
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    Ok(())
                }
                Err(error) => {
                    println!("sha256_prove_ok=false");
                    println!("error={error}");
                    Ok(())
                }
            }
        }
        _ => {
            eprintln!("commands: selftest | prove real|dummy [poseidon2] | hashprobe real|dummy");
            Ok(())
        }
    };
    if let Err(error) = result {
        eprintln!("ERROR: {error}");
        std::process::exit(1);
    }
}
