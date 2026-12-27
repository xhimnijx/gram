//! Phase V1-4 wallet-core vertical-slice tests (mnemonic, address, encrypted
//! snapshot, memo/payment proof, coin selection).

use gram_crypto::{aes256_gcm_encrypt, ml_kem};
use gram_circuit_v1::types::StatementV1;
use gram_storage::BlockTransaction;
use gram_pow::{
    encode_digest_v1, note_aead_aad_v1, note_commitment_v1, normal_ct_v1,
    view_tag_v1, CiphertextV1, DigestV1, CT_V1_AEAD_RANGE, CT_V1_LEN, GENESIS_TIME,
};
use gram_types::{hash_tagged, Hash};
use gram_wallet::address::{
    decode_address_v1, encode_address_v1, AddressV1, NetworkId, PaymentUriV1,
};
use gram_wallet::coinselect::{
    build_consolidation_tx, select_coins_v1, CoinCandidateV1, CoinSelectionV1, FeeTier,
};
use gram_wallet::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use gram_wallet::mnemonic::{
    birthday_week_from_height_v1, derive_subaddress_sk_v1, derive_subaddress_v1,
    mnemonic_from_entropy_24_v1, mnemonic_from_entropy_25_v1, parse_mnemonic_24_v1, parse_mnemonic_v1,
    wallet_keys_from_master_v1, Argon2ParamsV1, FullViewKeyV1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::mnemonic;
use gram_wallet::memo::{
    decode_memo_region_v1, decode_note_plaintext_with_memo_v1, encode_memo_region_v1,
    encode_note_plaintext_with_memo_v1, make_outgoing_record_v1, MemoV1,
};
use gram_wallet::payment::{verify_payment_proof_v1, PaymentProofV1};
use gram_wallet::{
    aead_key_nonce_v1, encrypt_note_v1, encrypt_note_v1_with_memo_with_seed,
    digest_to_field_v1, encrypt_outgoing_record_output_v1, fresh_dummy_input_v1, WalletError,
    WalletKeys,
};

fn chain_id() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn words(seed: u64, index: u8) -> [u32; 4] {
    let hash = hash_tagged(
        "gram/v1/v14-test/words",
        &[&seed.to_le_bytes(), &[index]],
    );
    std::array::from_fn(|i| {
        u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap())
            % gram_pow::KOALA_BEAR_MODULUS
    })
}

fn digest_seed(tag: &str, seed: u64, index: u8) -> DigestV1 {
    let hash = hash_tagged(tag, &[&seed.to_le_bytes(), &[index]]);
    std::array::from_fn(|i| {
        u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap())
            % gram_pow::KOALA_BEAR_MODULUS
    })
}

#[test]
fn mnemonic_24_25_birthday_passphrase_subaddress_checksum() {
    let entropy = [0x5Au8; 32];
    let week = birthday_week_from_height_v1(1_000_000);
    assert_eq!(week, 198);
    let phrase25 = mnemonic_from_entropy_25_v1(&entropy, week).unwrap();
    assert_eq!(phrase25.split_whitespace().count(), 25);
    let parsed25 = parse_mnemonic_v1(&phrase25, None).unwrap();
    assert_eq!(parsed25.entropy, entropy);
    assert_eq!(parsed25.birthday_week, week);
    assert_eq!(parsed25.birthday_height, week as u64 * 5040);
    // Typo/checksum rejection: replace the final word with a different valid
    // word while keeping 25 words.
    let mut words: Vec<&str> = phrase25.split_whitespace().collect();
    words[24] = if words[24] == "abandon" { "ability" } else { "abandon" };
    let typo = words.join(" ");
    assert!(parse_mnemonic_v1(&typo, None).is_err());

    let phrase24 = mnemonic_from_entropy_24_v1(&entropy);
    assert_eq!(phrase24.split_whitespace().count(), 24);
    let parsed24 = parse_mnemonic_24_v1(&phrase24, 1_000_000).unwrap();
    assert_eq!(parsed24.entropy, entropy);
    assert_eq!(parsed24.birthday_week, 198);
    assert!(parse_mnemonic_v1(&phrase24, None).is_err());
    assert_eq!(parse_mnemonic_v1(&phrase24, Some(1_000_000)).unwrap().entropy, entropy);

    let master_a = mnemonic::master_key_v1(&phrase25, "", ARGON2_PRODUCTION_V1).unwrap();
    let master_b = mnemonic::master_key_v1(&phrase25, "passphrase", ARGON2_PRODUCTION_V1).unwrap();
    let master_a2 = mnemonic::master_key_v1(&phrase25, "", ARGON2_PRODUCTION_V1).unwrap();
    assert_eq!(*master_a, *master_a2);
    assert_ne!(*master_a, *master_b);
    // Canonicalization: whitespace/24-vs-25 encodings of the same entropy
    // derive the identical master key (birthday is not part of the preimage).
    let messy_phrase = format!(" \n\t{}  ", phrase25.replace(' ', "  \t"));
    let master_messy = mnemonic::master_key_v1(&messy_phrase, "", ARGON2_PRODUCTION_V1).unwrap();
    assert_eq!(*master_a, *master_messy);
    let master24 =
        mnemonic::master_key_v1(&phrase24, "passphrase", ARGON2_PRODUCTION_V1).unwrap();
    assert_eq!(*master_b, *master24);
    let parsed_debug = format!("{parsed25:?}");
    assert!(parsed_debug.contains("<redacted>"));
    assert!(!parsed_debug.contains("5a5a5a"));
    assert_eq!(mnemonic::bip39_english_words().len(), 2048);

    let chain = chain_id();
    let g_pool1 = gram_pow::hash_pool_v1(&chain);
    let sk_a = derive_subaddress_sk_v1(&master_a, 0, 0).unwrap();
    let sk_a2 = derive_subaddress_sk_v1(&master_a, 0, 0).unwrap();
    assert_eq!(*sk_a, *sk_a2);
    assert!(sk_a.iter().all(|word| *word < gram_pow::KOALA_BEAR_MODULUS));
    let sk_3 = derive_subaddress_sk_v1(&master_a, 0, 3).unwrap();
    assert_ne!(*sk_a, *sk_3);
    let sub0 = derive_subaddress_v1(&master_a, &g_pool1, 0, 0).unwrap();
    let sub3 = derive_subaddress_v1(&master_a, &g_pool1, 0, 3).unwrap();
    assert_ne!(sub0.pk, sub3.pk);
    assert_eq!(sub0.sk, *sk_a);
    let wallet3 = wallet_keys_from_master_v1(&master_a, chain, 0, 3).unwrap();
    assert_eq!(wallet3.pk, sub3.pk);
    assert_eq!(wallet3.sk, *sk_3);
    assert_eq!(wallet3.kem.encapsulation_key, sub3.kem.as_ref().unwrap().encapsulation_key);

    let view = FullViewKeyV1::from_master_v1(&master_a, &g_pool1, week, 0, 4).unwrap();
    assert_eq!(view.addresses.len(), 4);
    assert_eq!(view.address(0).unwrap().pk, sub0.pk);
    assert_eq!(view.address(3).unwrap().pk, sub3.pk);
    assert!(view.address(9).is_none());
    assert!(FullViewKeyV1::from_master_v1(&master_a, &g_pool1, week, 0, 65).is_err());
    let mut expanded = view.clone();
    expanded.expand_gap_v1(&master_a, 5).unwrap();
    assert_eq!(expanded.addresses.len(), 5);
    assert_eq!(expanded.address(4).unwrap().pk, derive_subaddress_v1(&master_a, &g_pool1, 0, 4).unwrap().pk);

    // A non-mnemonic / wrong-word-count phrase is rejected, and the fast
    // Argon2 parameter set is not accepted by production builds.
    assert!(parse_mnemonic_v1("abandon abandon abandon", None).is_err());
    let fast = Argon2ParamsV1 { m_kib: 64, t: 1, p: 1 };
    #[cfg(not(feature = "test-utils"))]
    assert!(matches!(
        mnemonic::master_key_v1(&phrase25, "", fast),
        Err(WalletError::InvalidParams)
    ));
    #[cfg(feature = "test-utils")]
    assert!(mnemonic::master_key_v1(&phrase25, "", fast).is_ok());
    let too_high = Argon2ParamsV1 { m_kib: 262_145, t: 3, p: 1 };
    assert!(matches!(
        mnemonic::master_key_v1(&phrase25, "", too_high),
        Err(WalletError::InvalidParams)
    ));
    let _ = (sub0.idx, fresh_dummy_input_v1(chain).unwrap().value);
}

#[test]
fn address_codec_network_prefixes_and_payment_uri() {
    let chain = chain_id();
    let keys = WalletKeys::from_seed(chain, &[0x61; 32], 0).unwrap();
    let ek = keys.kem.encapsulation_key;
    for (network, prefix) in [
        (NetworkId::Mainnet, "gram1"),
        (NetworkId::Testnet, "tgram1"),
        (NetworkId::Regtest, "rgram1"),
    ] {
        let address = AddressV1 { network, pk: keys.pk, ek };
        let text = encode_address_v1(&address).unwrap();
        assert!(text.starts_with(prefix));
        assert!(text.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        assert_eq!(decode_address_v1(&text).unwrap(), address);
        // Mixed/upper case, truncation, extra char, wrong network prefix.
        let mut mixed = text.clone();
        mixed.replace_range(0..1, "G");
        assert!(decode_address_v1(&mixed).is_err());
        assert!(decode_address_v1(&text[..text.len() - 1]).is_err());
        assert!(decode_address_v1(&format!("{text}q")).is_err());
        let other = if network == NetworkId::Mainnet { "tgram1" } else { "gram1" };
        let wrong_prefix = format!("{other}{}", &text[prefix.len()..]);
        assert!(decode_address_v1(&wrong_prefix).is_err());
        // Payload checksum bit flip.
        let mut chars: Vec<char> = text.chars().collect();
        let pos = prefix.len() + 20;
        chars[pos] = if chars[pos] == 'q' { 'p' } else { 'q' };
        let tampered: String = chars.into_iter().collect();
        assert!(decode_address_v1(&tampered).is_err());
    }

    let uri = PaymentUriV1 {
        address: encode_address_v1(&AddressV1 {
            network: NetworkId::Mainnet,
            pk: keys.pk,
            ek,
        })
        .unwrap(),
        amount_atoms: Some(123_456),
        memo: Some("coffee & cake %".to_string()),
    };
    let text = uri.format().unwrap();
    assert!(text.starts_with("gram:gram1"));
    assert_eq!(PaymentUriV1::parse(&text).unwrap(), uri);
    assert_eq!(
        PaymentUriV1::parse(&format!("gram:{}", uri.address)).unwrap(),
        PaymentUriV1 {
            address: uri.address.clone(),
            amount_atoms: None,
            memo: None
        }
    );
    for bad in [
        format!("gram:{}?amount=abc", uri.address),
        format!("gram:{}?amount=0", uri.address),
        format!("gram:{}?memo={}", uri.address, "x".repeat(225)),
        format!("gram:{}?amount=1&unknown=x", uri.address),
        format!("gram:{}?memo=%ZZ", uri.address),
        format!("gram:{}?amount=1&amount=2", uri.address),
        format!("gram:{}?", uri.address),
        format!("other:{}", uri.address),
    ] {
        assert!(PaymentUriV1::parse(&bad).is_err(), "bad uri accepted: {bad}");
    }
    assert!(PaymentUriV1 {
        address: uri.address.clone(),
        amount_atoms: Some(0),
        memo: None
    }
    .format()
    .is_err());
    assert!(PaymentUriV1 {
        address: uri.address.clone(),
        amount_atoms: Some(1),
        memo: Some("x".repeat(225))
    }
    .format()
    .is_err());
}

#[test]
fn encrypted_snapshot_wrong_password_bitflips_and_nonce_uniqueness() {
    let state = b"canonical wallet state: birthday, subaddrs, notes, pending, log";
    let params = ARGON2_PRODUCTION_V1;
    let first = seal_encrypted_snapshot_v1(b"correct horse", state, params).unwrap();
    assert_eq!(&first[..8], b"GRAMWLT1");
    assert_eq!(first[8], 1);
    assert_eq!(&open_encrypted_snapshot_v1(b"correct horse", &first).unwrap()[..], state);
    // Fresh salt and fresh nonce every persist; envelopes differ.
    let second = seal_encrypted_snapshot_v1(b"correct horse", state, params).unwrap();
    assert_ne!(first[37..49], second[37..49], "nonce must be fresh every persist");
    assert_ne!(first, second);

    assert_eq!(
        open_encrypted_snapshot_v1(b"wrong password", &first),
        Err(WalletError::DecryptionFailed)
    );
    // Any bitflip in the unencrypted header or ciphertext fails cleanly.
    for position in [0usize, 25, 40, 48, 49, first.len() - 1] {
        let mut tampered = first.clone();
        tampered[position] ^= 0x01;
        let result = open_encrypted_snapshot_v1(b"correct horse", &tampered);
        assert!(
            matches!(result, Err(WalletError::CorruptState) | Err(WalletError::DecryptionFailed)),
            "bitflip at {position} produced {result:?}"
        );
    }
    assert!(open_encrypted_snapshot_v1(b"correct horse", &first[..48]).is_err());
    assert!(open_encrypted_snapshot_v1(b"correct horse", &[]).is_err());

    // Non-production Argon2 parameters are rejected outside test-utils builds.
    let fast = Argon2ParamsV1 { m_kib: 64, t: 1, p: 1 };
    #[cfg(not(feature = "test-utils"))]
    assert!(matches!(
        seal_encrypted_snapshot_v1(b"pw", state, fast),
        Err(WalletError::InvalidParams)
    ));
    #[cfg(feature = "test-utils")]
    assert!(seal_encrypted_snapshot_v1(b"pw", state, fast).is_ok());
}

fn forge_memo_ciphertext(
    keys: &WalletKeys,
    plaintext: &[u8; 266],
    seed: [u8; 32],
) -> (CiphertextV1, [u8; 32]) {
    let bundle = keys.bundle();
    let (kem_ct, shared_secret) = ml_kem::encapsulate(&bundle.ek_kem, &seed).unwrap();
    let g_bytes = encode_digest_v1(&keys.g_pool1).unwrap();
    let tag = view_tag_v1(&shared_secret, &g_bytes);
    let empty = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &kem_ct, &empty);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let aead = aes256_gcm_encrypt(&key, &nonce, plaintext, &aad).unwrap();
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    aead_bytes.copy_from_slice(&aead);
    (normal_ct_v1(tag, &kem_ct, &aead_bytes), shared_secret)
}

#[test]
fn memo_00_01_02_scan_outgoing_sender_recovery_and_payment_proof() {
    let chain = chain_id();
    let sender = WalletKeys::from_seed(chain, &[0x71; 32], 0).unwrap();
    let recipient = WalletKeys::from_seed(chain, &[0x72; 32], 0).unwrap();
    let g = sender.g_pool1;
    let rho = words(1, 0);
    let rcm = words(1, 1);

    // Direct memo region round-trips and strict padding/type rejection.
    assert_eq!(decode_memo_region_v1(&encode_memo_region_v1(&MemoV1::Empty).unwrap()).unwrap(), MemoV1::Empty);
    let utf = MemoV1::Utf8("hello memo".to_string());
    assert_eq!(decode_memo_region_v1(&encode_memo_region_v1(&utf).unwrap()).unwrap(), utf);
    let change0_rho = words(3, 0);
    let change0_rcm = words(3, 1);
    let record = make_outgoing_record_v1(
        &g,
        &sender.ovk,
        &change0_rho,
        &change0_rcm,
        &recipient.pk,
        9,
        &words(2, 0),
        &words(2, 1),
        &[0x44; 32],
        b"lunch",
    )
    .unwrap();
    assert_eq!(
        decode_memo_region_v1(&encode_memo_region_v1(&MemoV1::Outgoing(record.clone())).unwrap()).unwrap(),
        MemoV1::Outgoing(record.clone())
    );
    let mut bad_empty = encode_memo_region_v1(&MemoV1::Empty).unwrap();
    bad_empty[100] = 1;
    assert!(decode_memo_region_v1(&bad_empty).is_err());
    let mut bad_utf = encode_memo_region_v1(&utf).unwrap();
    bad_utf[2 + "hello memo".len()] = 1;
    assert!(decode_memo_region_v1(&bad_utf).is_err());
    let mut bad_out = encode_memo_region_v1(&MemoV1::Outgoing(record.clone())).unwrap();
    bad_out[225] = 1;
    assert!(decode_memo_region_v1(&bad_out).is_err());
    let mut invalid_utf8 = record.clone();
    invalid_utf8.memo = vec![0xff, 0xfe];
    assert!(encode_memo_region_v1(&MemoV1::Outgoing(invalid_utf8)).is_err());
    let mut bad_utf8_region = encode_memo_region_v1(&MemoV1::Outgoing(record.clone())).unwrap();
    bad_utf8_region[138] = 0xff;
    assert!(decode_memo_region_v1(&bad_utf8_region).is_err());
    let mut too_long = record.clone();
    too_long.memo = vec![b'a'; 89];
    assert!(encode_memo_region_v1(&MemoV1::Outgoing(too_long)).is_err());

    // Memo 0x00 existing encryption/decryption still works.
    let enc00 = encrypt_note_v1(&g, &sender.bundle(), 1234, &rho, &rcm).unwrap();
    let mut telemetry = gram_wallet::ScanTelemetry::default();
    assert_eq!(sender.scan_normal(&enc00.commitment, &enc00.ciphertext, &mut telemetry).unwrap().value, 1234);

    // Memo 0x01 recipient decrypts and credits.
    let enc01 = encrypt_note_v1_with_memo_with_seed(
        &g,
        &recipient.bundle(),
        77,
        &rho,
        &rcm,
        &MemoV1::Utf8("coffee".to_string()),
        &[0x81; 32],
    )
    .unwrap();
    let mut t = gram_wallet::ScanTelemetry::default();
    let scanned = recipient.scan_output_v1(&enc01.commitment, &enc01.ciphertext, &mut t).unwrap();
    assert_eq!(scanned.spendable.as_ref().unwrap().value, 77);
    assert!(scanned.outgoing.is_none());
    assert_eq!(t.plaintext_notes, 1);
    // sender cannot decrypt recipient output
    let mut t = gram_wallet::ScanTelemetry::default();
    assert_eq!(
        sender.scan_normal(&enc01.commitment, &enc01.ciphertext, &mut t),
        Err(WalletError::NotMine)
    );

    // Memo 0x02 zero-change self output: no credit, only OutgoingPaymentRecord.
    let change0 = encrypt_outgoing_record_output_v1(
        &g,
        &sender.bundle(),
        0,
        &change0_rho,
        &change0_rcm,
        &record,
    )
    .unwrap();
    let mut t = gram_wallet::ScanTelemetry::default();
    let scanned = sender.scan_output_v1(&change0.commitment, &change0.ciphertext, &mut t).unwrap();
    assert!(scanned.spendable.is_none());
    assert_eq!(scanned.outgoing.as_ref().unwrap().value, 9);
    assert_eq!(scanned.outgoing.as_ref().unwrap().memo, b"lunch");
    assert_eq!(t.plaintext_notes, 0);
    let mut t = gram_wallet::ScanTelemetry::default();
    assert_eq!(
        sender.scan_normal(&change0.commitment, &change0.ciphertext, &mut t),
        Err(WalletError::NotMine)
    );

    // Memo 0x02 with positive self change: both spendable change and record.
    let change1_rho = words(4, 0);
    let change1_rcm = words(4, 1);
    let record1 = make_outgoing_record_v1(
        &g,
        &sender.ovk,
        &change1_rho,
        &change1_rcm,
        &recipient.pk,
        9,
        &words(2, 0),
        &words(2, 1),
        &[0x44; 32],
        b"lunch",
    )
    .unwrap();
    let change1 = encrypt_outgoing_record_output_v1(
        &g,
        &sender.bundle(),
        5,
        &change1_rho,
        &change1_rcm,
        &record1,
    )
    .unwrap();
    let mut t = gram_wallet::ScanTelemetry::default();
    let scanned = sender.scan_output_v1(&change1.commitment, &change1.ciphertext, &mut t).unwrap();
    assert_eq!(scanned.spendable.as_ref().unwrap().value, 5);
    assert!(scanned.outgoing.is_some());
    assert_eq!(t.plaintext_notes, 1);

    // Malformed memos are uniform NotMine after valid decapsulation/AEAD.
    let mut bad_pt = encode_note_plaintext_with_memo_v1(5, &rho, &rcm, &utf).unwrap();
    bad_pt[40] = 0x02; // type 02 with an invalid/truncated record (zeros) -> memo invalid
    let (bad_ct, _) = forge_memo_ciphertext(&recipient, &bad_pt, [0x82; 32]);
    let bad_cm = note_commitment_v1(&g, 5, &recipient.pk, &rho, &rcm).unwrap();
    let mut t = gram_wallet::ScanTelemetry::default();
    assert_eq!(
        recipient.scan_normal(&bad_cm, &bad_ct, &mut t),
        Err(WalletError::NotMine)
    );
    let mut zero_pt = encode_note_plaintext_with_memo_v1(5, &rho, &rcm, &utf).unwrap();
    zero_pt[..8].copy_from_slice(&0u64.to_le_bytes());
    let (zero_ct, _) = forge_memo_ciphertext(&recipient, &zero_pt, [0x83; 32]);
    let mut t = gram_wallet::ScanTelemetry::default();
    assert_eq!(recipient.scan_normal(&bad_cm, &zero_ct, &mut t), Err(WalletError::NotMine));

    // PaymentProofV1: recipient memo, canonical binary/hex/base64 and tamper.
    let recipient_bundle = recipient.bundle();
    let value = 77u64;
    let shared_seed = [0x84; 32];
    let (ct_kem, ss) = ml_kem::encapsulate(&recipient_bundle.ek_kem, &shared_seed).unwrap();
    let g_bytes = encode_digest_v1(&g).unwrap();
    let tag = view_tag_v1(&ss, &g_bytes);
    let empty = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &ct_kem, &empty);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let pt = encode_note_plaintext_with_memo_v1(value, &rho, &rcm, &MemoV1::Utf8("coffee".into())).unwrap();
    let (key, nonce) = aead_key_nonce_v1(&ss, &g_bytes);
    let aead = aes256_gcm_encrypt(&key, &nonce, &pt, &aad).unwrap();
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    aead_bytes.copy_from_slice(&aead);
    let ct = normal_ct_v1(tag, &ct_kem, &aead_bytes);
    let cm = note_commitment_v1(&g, value, &recipient.pk, &rho, &rcm).unwrap();
    let mut t = gram_wallet::ScanTelemetry::default();
    let scanned = recipient.scan_output_v1(&cm, &ct, &mut t).unwrap();
    assert_eq!(scanned.spendable.unwrap().value, value);
    let statement = StatementV1 {
        g_pool1: digest_to_field_v1(&g).unwrap(),
        anchor_root: digest_to_field_v1(&g).unwrap(),
        nf: [
            digest_to_field_v1(&g).unwrap(),
            digest_to_field_v1(&enc00.commitment).unwrap(),
        ],
        cm_out: [
            digest_to_field_v1(&cm).unwrap(),
            digest_to_field_v1(&enc00.commitment).unwrap(),
        ],
        fee: 10_000,
        ct_binding_digest: digest_to_field_v1(&g).unwrap(),
    };
    let tx = BlockTransaction {
        statement,
        ct0: ct,
        ct1: enc00.ciphertext,
        proof: Vec::new(),
        exit_openings: None,
    };
    let txid = tx.txid().unwrap();
    let proof = PaymentProofV1::new(&g, &txid, 0, &recipient.pk, value, rho, rcm, ss).unwrap();
    let bytes = proof.encode().unwrap();
    assert_eq!(PaymentProofV1::decode(&bytes).unwrap(), proof);
    assert_eq!(PaymentProofV1::from_hex(&proof.to_hex().unwrap()).unwrap(), proof);
    assert_eq!(PaymentProofV1::from_base64(&proof.to_base64().unwrap()).unwrap(), proof);
    let verified = verify_payment_proof_v1(&proof, &tx, &g, &recipient.pk, value).unwrap();
    assert_eq!(verified.value, value);
    assert_eq!(verified.memo, b"coffee");
    let mut bad_proof = proof.clone();
    bad_proof.value = value + 1;
    assert!(verify_payment_proof_v1(&bad_proof, &tx, &g, &recipient.pk, value).is_err());
    let mut other_tx = tx.clone();
    other_tx.statement.fee += 1;
    assert!(verify_payment_proof_v1(&proof, &other_tx, &g, &recipient.pk, value).is_err());
    let mut bad_ct = tx.clone();
    bad_ct.ct0[1570] ^= 1;
    assert!(verify_payment_proof_v1(&proof, &bad_ct, &g, &recipient.pk, value).is_err());
    // Alice self-pay fraud: proof claims Alice as recipient but output commits Bob.
    let alice_proof =
        PaymentProofV1::new(&g, &txid, 0, &sender.pk, value, rho, rcm, ss).unwrap();
    assert_eq!(
        verify_payment_proof_v1(&alice_proof, &tx, &g, &sender.pk, value),
        Err(WalletError::InvalidPaymentProof)
    );
    // Wrong output index, minimum value floor.
    let mut wrong_idx = proof.clone();
    wrong_idx.output_index = 1;
    assert!(verify_payment_proof_v1(&wrong_idx, &tx, &g, &recipient.pk, value).is_err());
    assert!(verify_payment_proof_v1(&proof, &tx, &g, &recipient.pk, value + 1).is_err());
    // A Normal-classified tx carrying exit openings must be rejected.
    let mut with_exit = tx.clone();
    with_exit.exit_openings = Some([
        gram_pow::ExitOpeningV1 {
            value: 1,
            pk: recipient.pk,
            rho,
            rcm,
        },
        gram_pow::ExitOpeningV1 {
            value: 1,
            pk: recipient.pk,
            rho: words(9, 0),
            rcm: words(9, 1),
        },
    ]);
    assert!(verify_payment_proof_v1(&proof, &with_exit, &g, &recipient.pk, value).is_err());
    // Outgoing memo02 is never a valid payment-proof recipient memo.
    let mut outgoing_pt =
        encode_note_plaintext_with_memo_v1(5, &change1_rho, &change1_rcm, &MemoV1::Outgoing(record1.clone())).unwrap();
    let (out_ct, out_ss) = forge_memo_ciphertext(&sender, &mut outgoing_pt, [0x85; 32]);
    let out_cm = note_commitment_v1(&g, 5, &sender.pk, &change1_rho, &change1_rcm).unwrap();
    let out_tx = BlockTransaction {
        statement: StatementV1 {
            g_pool1: digest_to_field_v1(&g).unwrap(),
            anchor_root: digest_to_field_v1(&g).unwrap(),
            nf: [
                digest_to_field_v1(&g).unwrap(),
                digest_to_field_v1(&enc00.commitment).unwrap(),
            ],
            cm_out: [
                digest_to_field_v1(&out_cm).unwrap(),
                digest_to_field_v1(&enc00.commitment).unwrap(),
            ],
            fee: 10_000,
            ct_binding_digest: digest_to_field_v1(&g).unwrap(),
        },
        ct0: out_ct,
        ct1: enc00.ciphertext,
        proof: Vec::new(),
        exit_openings: None,
    };
    let out_txid = out_tx.txid().unwrap();
    let out_proof = PaymentProofV1::new(
        &g,
        &out_txid,
        0,
        &sender.pk,
        5,
        change1_rho,
        change1_rcm,
        out_ss,
    )
    .unwrap();
    assert_eq!(
        verify_payment_proof_v1(&out_proof, &out_tx, &g, &sender.pk, 1),
        Err(WalletError::InvalidPaymentProof)
    );
    assert!(PaymentProofV1::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut bad_bytes = bytes.clone();
    bad_bytes[0] ^= 1;
    assert!(PaymentProofV1::decode(&bad_bytes).is_err());

    // Explicit plaintext decoder also validates memo02/value0 rules.
    let pt_change0 = encode_note_plaintext_with_memo_v1(0, &words(5, 0), &words(5, 1), &MemoV1::Outgoing(record.clone())).unwrap();
    let (value0, _, _, memo0) = decode_note_plaintext_with_memo_v1(&pt_change0).unwrap();
    assert_eq!(value0, 0);
    assert!(matches!(memo0, MemoV1::Outgoing(_)));
}

#[test]
fn fee_tiers_cross_subaddress_watchonly_and_consolidation_plans() {
    let chain = chain_id();
    let g = gram_pow::hash_pool_v1(&chain);
    let master = [0x91u8; 32];
    let view = FullViewKeyV1::from_master_v1(&master, &g, 10, 0, 4).unwrap();
    assert_eq!(view.addresses.len(), 4);
    assert_ne!(view.address(0).unwrap().pk, view.address(3).unwrap().pk);
    // Watch-only material has dk for both indices but no spending key field.
    assert!(view.address(0).unwrap().dk.iter().any(|b| *b != 0));
    assert!(view.address(3).unwrap().dk.iter().any(|b| *b != 0));

    let coin = |id: u8, value: u64, spendable: bool, locked: bool| CoinCandidateV1 {
        id: digest_seed("gram/v1/v14-test/coin", id as u64, 0),
        value,
        spendable,
        locked,
    };
    assert_eq!(FeeTier::Standard.fee(), 10_000);
    assert_eq!(FeeTier::Priority.fee(), 20_000);
    assert_eq!(FeeTier::Urgent.fee(), 50_000);
    let overflow = select_coins_v1(
        &[coin(7, 100, true, false), coin(8, u64::MAX - 10, true, false)],
        u64::MAX - 10_000,
        FeeTier::Standard,
    )
    .unwrap();
    assert!(
        matches!(overflow, CoinSelectionV1::Fragmented(_)),
        "overflowing pair must never be BestTwo: {overflow:?}"
    );
    let target = 25_000u64;
    // Exact single: target + standard fee == 35_000.
    assert!(matches!(
        select_coins_v1(&[coin(1, 60_000, true, true), coin(2, 35_000, true, false)], target, FeeTier::Standard).unwrap(),
        CoinSelectionV1::ExactOne { value: 35_000, excess: 0, .. }
    ));
    // Smallest single covering target+fee.
    assert!(matches!(
        select_coins_v1(&[coin(1, 70_000, true, false), coin(2, 40_000, true, false), coin(3, 90_000, true, false)], target, FeeTier::Standard).unwrap(),
        CoinSelectionV1::ExactOne { value: 40_000, excess: 5_000, .. }
    ));
    // No single; best two (min excess, locked/spent excluded).
    let selection = select_coins_v1(
        &[
            coin(1, 20_000, true, false),
            coin(2, 15_000, true, false),
            coin(3, 12_000, true, false),
            coin(4, 99_000, true, true),
            coin(5, 99_000, false, false),
        ],
        target,
        FeeTier::Standard,
    )
    .unwrap();
    match selection {
        CoinSelectionV1::BestTwo { values, excess, .. } => {
            assert_eq!(values, [15_000, 20_000]);
            assert_eq!(excess, 0);
        }
        other => panic!("unexpected selection {other:?}"),
    }
    // Fragmented: no pair reaches target+fee; totals/locked rules reported.
    let fragmented = select_coins_v1(
        &[
            coin(1, 20_000, true, false),
            coin(2, 10_000, true, false),
            coin(3, 5_000, true, false),
            coin(4, 500_000, true, true),
        ],
        target,
        FeeTier::Standard,
    )
    .unwrap();
    match fragmented {
        CoinSelectionV1::Fragmented(balance) => {
            assert_eq!(balance.max_two_note_spendable, 30_000);
            assert_eq!(balance.total_spendable, 35_000);
            assert_eq!(balance.fee, 10_000);
            assert!(balance.recommended_consolidations >= 1);
        }
        other => panic!("unexpected fragmented result {other:?}"),
    }
    // Consolidation picks two smallest sum>fee, respects locks/spendability and max_txs.
    let plans = build_consolidation_tx(
        &[
            coin(1, 60_000, true, false),
            coin(2, 40_000, true, false),
            coin(3, 3_000, true, false),
            coin(4, 4_000, true, false),
            coin(5, 500_000, true, true),
            coin(6, 500_000, false, false),
        ],
        FeeTier::Standard,
        2,
    );
    assert_eq!(plans.len(), 2);
    assert_eq!([plans[0].inputs[0].value, plans[0].inputs[1].value], [3_000, 40_000]);
    assert_eq!([plans[1].inputs[0].value, plans[1].inputs[1].value], [4_000, 60_000]);
    assert_eq!(plans[0].fee, 10_000);
    assert!(plans.iter().all(|plan| plan.inputs[0].value + plan.inputs[1].value > plan.fee));
    assert_eq!(plans[0].output_value, 33_000);
    assert_eq!(plans[1].output_value, 54_000);
}
