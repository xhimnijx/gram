use std::time::Instant;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed: u8 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let network = args.get(2).cloned().unwrap_or_else(|| "genbench-net".into());
    let timestamp: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1_800_000_000);
    let g = gram_pow::derive_chain_id(&network, timestamp, &[seed; 32]).unwrap();
    let root = gram_storage::empty_state_root(&g);
    let started = Instant::now();
    let h = gram_pow::mine_genesis_header_with_time(g, root, timestamp).unwrap();
    println!("nonce={} elapsed={:?} block_id={}", h.nonce, started.elapsed(), hex::encode(h.block_id()));
}
