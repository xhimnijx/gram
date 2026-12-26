//! Native-hardware Argon2d verification benchmark. Not run inside the 7.8 GiB
//! QEMU VM for the acceptance gate. This measures the exact consensus tag.

use std::time::Instant;

use gram_pow::{argon2d_profile, Header, MAX_TARGET};
use gram_types::hash_tagged;

fn main() {
    let g = hash_tagged("gram/pow/native-benchmark", &[b"g"]);
    let header = Header::new(g, 1, [0u8; 64], 1_800_000_000, MAX_TARGET, [2u8; 64], [3u8; 64]);
    let bytes = header.encode();
    let warm = argon2d_profile(&bytes, &g).expect("Argon2d profile");
    let mut samples = Vec::new();
    let mut last = warm;
    for _ in 0..21 {
        let started = Instant::now();
        last = argon2d_profile(&bytes, &g).expect("Argon2d profile");
        samples.push(started.elapsed().as_micros() as f64 / 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    let median = samples[samples.len() / 2];
    println!("environment=native-hardware");
    println!("algorithm=Argon2d v1.3 m_cost=8192 KiB t_cost=1 p_cost=1 tag=32");
    println!("tag={}", hex::encode(last));
    println!("samples_ms={samples:?}");
    println!("median_ms={median:.3}");
    println!("acceptance_lt_10ms={}", median < 10.0);
    if !(median < 10.0) {
        std::process::exit(1);
    }
}
