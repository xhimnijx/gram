//! TCG-emulated scanning microbenchmark. This is a VM measurement, not the
//! Section 4.3 native consumer-CPU baseline.

use std::time::Instant;

use gram_types::hash_tagged;
use gram_wallet::{encrypt_note, trial_decrypt, ScanKey, WalletKeys};

fn main() {
    let g = hash_tagged("gram/phase3/scan-benchmark-genesis", &[b"tcg-emulated"]);
    let seed = [7u8; 32];
    let wallet = WalletKeys::from_seed(g, &seed, 0, 1).unwrap();
    let bundle = wallet.bundle(0).unwrap();
    let outputs: Vec<_> = (0u8..8)
        .map(|i| {
            encrypt_note(
                &g,
                i,
                &bundle,
                1_000 + i as u64,
                [i; 32],
                [i.wrapping_add(1); 32],
            )
            .unwrap()
        })
        .collect();
    let target_address = wallet.addresses[0].address;

    println!("environment=QEMU_TCG_vm");
    println!("outputs={}", outputs.len());
    println!("key_count,attempts,median_ms,median_us_per_attempt,hits");
    for key_count in [1usize, 4, 16, 32] {
        let mut keys = Vec::with_capacity(key_count);
        for k in 0usize..key_count {
            let key_seed = [(k as u8).wrapping_add(3); 32];
            keys.push(ScanKey::derive(&g, &key_seed, k as u32).unwrap());
        }
        // Ensure the legitimate key is among the candidates at the last
        // position, so every full scan includes the real decapsulation.
        keys[key_count - 1] = wallet.scan.clone();
        // One untimed full pass warms the portable/SIMD dispatch and caches.
        run_pass(&g, &outputs, &keys, target_address);
        let per_pass = outputs.len() * key_count;
        let attempts = per_pass * 3;
        let mut samples = Vec::new();
        let mut hits = 0usize;
        for _ in 0..3 {
            let started = Instant::now();
            hits += run_pass(&g, &outputs, &keys, target_address);
            samples.push(started.elapsed());
        }
        samples.sort();
        let median = samples[1];
        let us_per_attempt = median.as_secs_f64() * 1_000_000.0 / per_pass as f64;
        println!(
            "{key_count},{attempts},{:.3},{:.1},{hits}",
            median.as_secs_f64() * 1_000.0,
            us_per_attempt
        );
    }
}

fn run_pass(
    g: &[u8; 64],
    outputs: &[gram_wallet::EncryptedNote],
    keys: &[ScanKey],
    target_address: [u8; 64],
) -> usize {
    let mut hits = 0usize;
    for (j, output) in outputs.iter().enumerate() {
        for key in keys {
            if let Ok(opened) = trial_decrypt(
                g,
                0,
                j as u8,
                &output.commitment,
                &output.ciphertext.0,
                &key.decapsulation_key,
                &key.h_ek,
            ) {
                if opened.address == target_address && opened.value == 1_000 + j as u64 {
                    hits += 1;
                }
            }
        }
    }
    hits
}
