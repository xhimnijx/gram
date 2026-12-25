use std::{env, fs, process};

use gram_zk_verifier::{
    expected_verifier_parameters_digest, verify_canonical, CanonicalProof, VerifierError,
    ALLOWED_CONTROL_ROOT, CANONICAL_FORMAT_VERSION, CANONICAL_PROOF_BYTES, CANONICAL_PROOF_MAGIC,
    EXPECTED_SEAL_WORDS, HASH_PROFILE_POSEIDON2_BABYBEAR_V320, MAX_CANONICAL_PROOF_BYTES,
    RECURSION_PO2,
};

fn usage() -> ! {
    eprintln!(
        "gram-zk-verifier 0.1.0 - hardened standalone RISC Zero v3.2.0 Tier-T verifier\n\
         \n\
         USAGE:\n\
         \x20 gram-zk-verifier profile\n\
         \x20 gram-zk-verifier verify <canonical-proof.bin> <canonical-statement.bin> <image-id-hex>\n\
         \n\
         The only consensus proof codec is the fixed 223,007-byte Gram canonical v1\n\
         format. CBOR fixture files are accepted only by the test helper module, never\n\
         by this binary. The statement file is hashed byte-for-byte with no framing."
    );
    process::exit(2);
}

fn parse_image_id(text: &str) -> Result<[u32; 8], String> {
    let bytes = hex::decode(text).map_err(|err| format!("image-id hex: {err}"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "image-id must decode to exactly 32 bytes".to_string())?;
    let mut words = [0u32; 8];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("four-byte chunk"));
    }
    Ok(words)
}

fn image_id_hex(words: [u32; 8]) -> String {
    let mut bytes = [0u8; 32];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    hex::encode(bytes)
}

fn describe_rejection(error: &VerifierError) -> String {
    format!("{error:?}: {error}")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }

    match args[1].as_str() {
        "profile" => {
            println!(
                "risc0-zkvm pinned: 3.2.0 (tag v3.2.0, 31f6d18c3aac6032f2d1730f9886af3c2724ad6d)"
            );
            println!("gram canonical format version: {CANONICAL_FORMAT_VERSION}");
            println!(
                "hash profile id: {HASH_PROFILE_POSEIDON2_BABYBEAR_V320} (Poseidon2 over BabyBear)"
            );
            println!(
                "magic: {:?}",
                std::str::from_utf8(&CANONICAL_PROOF_MAGIC).unwrap()
            );
            println!("accepted proof: canonical v1, Poseidon2 succinct only");
            println!("recursion po2: {RECURSION_PO2}");
            println!("seal words: {EXPECTED_SEAL_WORDS}");
            println!("canonical proof bytes: {CANONICAL_PROOF_BYTES}");
            println!("max canonical proof bytes: {MAX_CANONICAL_PROOF_BYTES}");
            println!("control_root: {ALLOWED_CONTROL_ROOT}");
            println!("inner_control_root: none (defaults to control_root)");
            println!(
                "allowed-control Merkle depth: {}",
                gram_zk_verifier::ALLOWED_CODE_MERKLE_DEPTH
            );
            println!(
                "pinned verifier_parameters digest: {}",
                expected_verifier_parameters_digest()
            );
            println!("statement binding: exact byte slice supplied by caller");
            println!("metadata carried on wire: none");
        }
        "verify" => {
            if args.len() != 5 {
                usage();
            }
            let proof = match fs::read(&args[2]) {
                Ok(bytes) => bytes,
                Err(err) => {
                    eprintln!("failed to read canonical proof {}: {err}", args[2]);
                    process::exit(2);
                }
            };
            let statement = match fs::read(&args[3]) {
                Ok(bytes) => bytes,
                Err(err) => {
                    eprintln!("failed to read canonical statement {}: {err}", args[3]);
                    process::exit(2);
                }
            };
            let image_id = match parse_image_id(&args[4]) {
                Ok(image_id) => image_id,
                Err(err) => {
                    eprintln!("{err}");
                    process::exit(2);
                }
            };

            match verify_canonical(image_id, &statement, &proof) {
                Ok(()) => {
                    let parsed = CanonicalProof::decode(&proof).expect("already verified");
                    println!(
                        "VERIFIED: proof_bytes={} seal_words={} statement_bytes={} image_id={}",
                        proof.len(),
                        parsed.seal.len(),
                        statement.len(),
                        image_id_hex(image_id)
                    );
                    println!("claim_digest: {}", parsed.claim_digest);
                    println!("control_id: {}", parsed.control_id);
                }
                Err(error) => {
                    eprintln!("REJECTED: {}", describe_rejection(&error));
                    process::exit(1);
                }
            }
        }
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("unknown command: {other}");
            usage();
        }
    }
}
